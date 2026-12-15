//! Точка входа приложения `flagsight`: разбор командной строки и десять команд.
//!
//! `flows` — таблица соединений из pcap-файла; `show` — подробности одного соединения
//! (HTTP-обмены или сырые данные); `packets` — список пакетов, как в tcpdump; `analyze` (этап 2)
//! — прогнать дамп через детекторы и напечатать срабатывания; `inspect` (этап 2) — показать все
//! признаки одного соединения «под микроскопом»; `live` — захват с интерфейса в реальном времени
//! (с этапа 2 — вместе с анализом и горячей перезагрузкой правил); `interfaces` — список
//! интерфейсов.
//!
//! Этап 3: `learn` — собрать эталон чекера по началу дампа (learn.rs); `chain` — восстановить
//! цепочки атак (chains.rs); `ban` — сгенерировать правила файрвола (ban.rs). У `analyze` появилась
//! опция `--chains`, у всех команд анализа — `--baseline`.
//!
//! Это единственный крейт, где используется `anyhow`. В библиотеках ошибки — точные enum
//! (thiserror), чтобы вызывающий мог их различать. В приложении ошибку уже никто не разбирает —
//! её показывают человеку, поэтому важнее удобство и контекст («не могу открыть такой-то файл»),
//! а не тип (лекция 5, слайды «thiserror для библиотек», «anyhow для приложений»).

// Модули бинарного крейта: analysis — пул потоков-анализаторов и перезагрузка правил (этап 2),
// cli — описание аргументов, output — печать, pipeline — поток захвата и конвейер сборки
// соединений, report — накопление результатов и JSON-отчёт (этап 2). Этап 3: ban, chains, learn —
// по модулю на команду; в каждом функция `run`, которую вызывает `main`.
mod analysis;
mod ban;
mod chains;
mod cli;
mod learn;
mod output;
mod pipeline;
mod report;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use anyhow::{Context, bail};
use clap::Parser;
use flagsight_capture::open_file;
use flagsight_proto::{Transport, decode};

use flagsight_chain::{ChainConfig, attack_chains};
use flagsight_detect::{Alert, ClientTracker, Severity, SubjectKind};

use crate::analysis::SharedEngine;
use crate::cli::{
    AnalyzeArgs, Cli, Command, FlowsArgs, InspectArgs, LiveArgs, PacketsArgs, ShowArgs,
};
use crate::output::FlowSummary;
use crate::pipeline::Clock;
use crate::report::Collector;

// main может возвращать Result: при Err программа печатает ошибку (вместе с цепочкой причин из
// anyhow) и завершается с ненулевым кодом. `anyhow::Result<T>` — это `Result<T, anyhow::Error>`,
// а anyhow::Error умеет принять любую ошибку, реализующую std::error::Error, поэтому `?` работает
// и с CaptureError, и с ошибками serde_json, и с ctrlc.
fn main() -> anyhow::Result<()> {
    // Метод сгенерирован derive-макросом clap: разбирает аргументы и при ошибке сам печатает
    // справку и завершает программу.
    let cli = Cli::parse();
    // match по enum команд исчерпывающий: добавив новую команду и забыв ветку, получим ошибку
    // компиляции. `args` перемещается (move) в функцию-обработчик.
    match cli.command {
        Command::Flows(args) => flows(args),
        Command::Show(args) => show(args),
        Command::Packets(args) => packets(args),
        Command::Analyze(args) => analyze(args),
        Command::Learn(args) => learn::run(args),
        Command::Chain(args) => chains::run(args),
        Command::Ban(args) => ban::run(args),
        Command::Inspect(args) => inspect(args),
        Command::Live(args) => live(args),
        Command::Interfaces => interfaces(),
    }
}

// Команда `flows`: прогнать файл через конвейер и напечатать по строке на соединение.
fn flows(args: FlowsArgs) -> anyhow::Result<()> {
    let source =
        // `with_context` (трейт anyhow::Context) добавляет к ошибке пояснение, сохраняя исходную
        // как причину. Замыкание вызывается только при ошибке, поэтому format! на успешном пути
        // не выполняется. Затем `?` превращает CaptureError в anyhow::Error.
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    let mut summaries = Vec::new();
    // `Clock::Capture` — часами служит время пакетов из файла: дамп читается быстрее, чем
    // записывался, и настенные часы тут ни при чём (см. pipeline::Clock).
    //
    // Последний аргумент — замыкание, которое конвейер вызывает для каждого завершённого потока.
    // Оно захватывает `summaries` по изменяемой ссылке (поэтому его тип — FnMut), а `flow`
    // получает по значению. От потока сразу оставляем только краткую сводку: сам Flow (с
    // мегабайтами данных) уничтожается в конце замыкания, память не копится.
    let stats = pipeline::run(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        |flow| {
            // `is_none_or`: фильтр не задан ИЛИ порт сервера совпадает.
            if args.port.is_none_or(|p| flow.server.port == p) {
                summaries.push(FlowSummary::from_flow(&flow));
            }
        },
    )?;
    // Потоки завершаются в произвольном порядке (короткие раньше длинных) — сортируем по номеру
    // для стабильного вывода.
    summaries.sort_by_key(|s| s.id);

    if args.json {
        for s in &summaries {
            // Формат JSON Lines: один объект на строку — удобно для grep и jq.
            println!("{}", serde_json::to_string(s)?);
        }
    } else {
        output::print_header();
        // Метод передан как функция: `FlowSummary::print_line` имеет тип fn(&FlowSummary), что и
        // требуется for_each.
        summaries.iter().for_each(FlowSummary::print_line);
    }
    output::print_stats(&stats, summaries.len());
    Ok(())
}

// Команда `show`: тот же конвейер, но оставляем себе один поток с нужным id. Номера потоков
// присваиваются по порядку появления в файле, поэтому id из `flows` совпадает с id здесь.
fn show(args: ShowArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    let mut found = None;
    pipeline::run(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        |flow| {
            if flow.id == args.flow_id {
                // Здесь замыкание забирает владение потоком и перекладывает его во внешнюю
                // переменную.
                found = Some(flow);
            }
        },
    )?;
    // let-else + макрос `bail!` из anyhow: «вернуть ошибку с таким текстом».
    let Some(flow) = found else {
        bail!("flow {} not found", args.flow_id);
    };
    output::print_flow(&flow, args.raw, args.max_body);
    Ok(())
}

// Команда `analyze` (этап 2): прогнать дамп через детекторы, печатать срабатывания по мере
// появления, в конце — сводку и, если просили, JSON-отчёт.
fn analyze(args: AnalyzeArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    // Движок заворачивается в те же три слоя, что и для `live`, хотя при чтении файла правила не
    // перезагружаются: так у `analysis::analyze` одна сигнатура для обоих режимов.
    let engine: SharedEngine = Arc::new(RwLock::new(Arc::new(analysis::load_engine(&args.rules)?)));
    // Перевод типа CLI в тип библиотеки (см. `impl From` в cli.rs).
    let min = Severity::from(args.min_severity);
    // Этап 3: для цепочек нужны сами соединения с данными, а не только сводки. Сохраняются они
    // только по запросу: это вся память дампа.
    let mut collector = if args.chains {
        Collector::keeping_flows()
    } else {
        Collector::default()
    };
    let stats = analysis::analyze(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        &engine,
        analysis::worker_count(args.workers),
        // Замыкание выполняется в потоке вывода. Оно захватывает `collector` по изменяемой ссылке —
        // локальную переменную этой функции, из другого потока. Это допустимо только потому, что
        // внутри `analysis::analyze` используется `thread::scope`: поток гарантированно завершится
        // раньше, чем `collector` выйдет из области видимости.
        |result| {
            // Сначала печать (по ссылке), потом `result` целиком уходит в collector (по значению).
            emit_alerts(&result.alerts, min, false);
            collector.add(result);
        },
    )?;
    // К этой строке все потоки уже завершены, заимствование `collector` замыканием закончилось — им
    // снова можно пользоваться напрямую.
    collector.sort();
    output::print_alert_summary(&collector);
    output::print_stats(&stats, collector.flows.len());
    // Этап 3: цепочки атак по сохранённым соединениям. `if` — выражение: в одной ветке вектор
    // цепочек, в другой — пустой вектор; так `chains` существует в обоих случаях и передаётся в
    // отчёт.
    let chains = if args.chains {
        // Шаблон флага берётся из загруженных правил и компилируется ещё раз — библиотеке chain
        // нужен свой Regex. Эталон тоже читается повторно (движок хранит свою копию и наружу её не
        // отдаёт).
        let flag = regex::bytes::Regex::new(&engine_flag(&engine))?;
        let baseline = analysis::load_baseline(&args.rules)?;
        let chains = attack_chains(
            &collector.raw_flows,
            &flag,
            // `Option<Baseline>` -> `Option<&Baseline>`: библиотека получает ссылку, владение
            // остаётся здесь.
            baseline.as_ref(),
            &ChainConfig::default(),
            2048,
        );
        println!();
        // Имя `chains` внутри блока — локальная переменная, заслоняющая модуль `chains` в
        // выражениях; путь `chains::print_chain` при этом по-прежнему указывает на модуль —
        // значения и модули живут в разных пространствах имён.
        for (n, chain) in chains.iter().enumerate() {
            chains::print_chain(n + 1, chain, false);
        }
        chains
    } else {
        Vec::new()
    };
    if let Some(path) = &args.report {
        report::write(path, &stats, &collector, &chains)?;
        eprintln!("report written to {}", path.display());
    }
    Ok(())
}

// Достать строку шаблона флага из разделяемого движка. Блокировка чтения берётся на время одного
// выражения: guard — временное значение и уничтожается в конце оператора. `clone()` нужен потому,
// что ссылка на строку не может пережить guard. Отравленную блокировку забираем как есть
// (`PoisonError::into_inner`) — так же, как в analysis.rs.
fn engine_flag(engine: &SharedEngine) -> String {
    engine
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .rules()
        .flag_regex
        .clone()
}

// Печать срабатываний не ниже порога. Сравнение `a.severity >= min` работает благодаря
// `derive(PartialOrd, Ord)` у Severity.
fn emit_alerts(alerts: &[Alert], min: Severity, json: bool) {
    for alert in alerts.iter().filter(|a| a.severity >= min) {
        if json {
            match serde_json::to_string(alert) {
                Ok(line) => println!("{line}"),
                Err(e) => eprintln!("warning: {e}"),
            }
        } else {
            output::print_alert(alert);
        }
    }
}

// Команда `inspect` (этап 2): показать все признаки и срабатывания одного соединения — «запрос под
// микроскопом». Работает в одном потоке, без пула.
fn inspect(args: InspectArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    let engine = analysis::load_engine(&args.rules)?;
    let mut flows = Vec::new();
    pipeline::run(
        source,
        pipeline::flow_config(&args.table),
        Clock::Capture,
        |flow| {
            // Сохраняются и все соединения с меньшими номерами: признаки `client.*` зависят от
            // истории клиента, и чтобы они получились такими же, как при полном анализе, эту
            // историю нужно воспроизвести.
            if flow.id <= args.flow_id {
                flows.push(flow);
            }
        },
    )?;
    flows.sort_by_key(|f| f.id);
    // Потоков здесь нет, но API движка принимает `&Mutex<ClientTracker>` — создаём локальный.
    // Захват свободного мьютекса стоит одну атомарную операцию.
    let clients = Mutex::new(ClientTracker::default());
    // let-else: номер не найден — выходим с ошибкой (`bail!` из anyhow).
    let Some(target) = flows.iter().position(|f| f.id == args.flow_id) else {
        bail!("flow {} not found", args.flow_id);
    };
    // «Прогрев» статистики клиентов: по предыдущим соединениям признаки извлекаются, а результат
    // отбрасывается — важен побочный эффект в трекере.
    for flow in &flows[..target] {
        engine.extract(flow, &clients);
    }
    let flow = &flows[target];
    let analysis = engine.analyze(flow, &clients);
    // Фильтр по `--exchange`: без опции подходят все объекты; с опцией — только HTTP-обмен с этим
    // номером. Замыкание захватывает `args.exchange` (Option<usize> — Copy).
    let wanted = |kind: &SubjectKind| match (args.exchange, kind) {
        (None, _) => true,
        (Some(n), SubjectKind::Http { index }) => n == *index,
        (Some(_), _) => false,
    };

    if args.json {
        let subjects: Vec<_> = analysis
            .subjects
            .iter()
            .filter(|s| wanted(&s.kind))
            // Макрос `json!` строит serde_json::Value из литерала, подставляя любые значения,
            // реализующие Serialize: вид объекта, время и набор признаков (FeatureSet сериализуется
            // как словарь).
            .map(|s| serde_json::json!({ "kind": s.kind, "ts": s.ts.secs_f64(), "features": s.features }))
            .collect();
        let alerts: Vec<_> = analysis
            .alerts
            .iter()
            .filter(|a| wanted(&a.subject))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({ "flow": flow.id, "subjects": subjects, "alerts": alerts })
            )?
        );
        return Ok(());
    }

    // Текстовый вывод: для каждого объекта — признаки и его срабатывания.
    println!("flow {}  {} -> {}", flow.id, flow.client, flow.server);
    for subject in analysis.subjects.iter().filter(|s| wanted(&s.kind)) {
        output::print_subject(subject);
        let alerts: Vec<_> = analysis
            .alerts
            .iter()
            // Срабатывание привязано к объекту через SubjectKind (для HTTP — с номером обмена).
            .filter(|a| a.subject == subject.kind)
            .collect();
        if alerts.is_empty() {
            println!("  no alerts");
        }
        for alert in alerts {
            println!("  ! {} [{}] {}", alert.rule, alert.severity, alert.message);
        }
        println!();
    }
    Ok(())
}

// Команда `packets`: без таблицы потоков и без второго потока ОС — просто читаем и печатаем
// каждый пакет.
fn packets(args: PacketsArgs) -> anyhow::Result<()> {
    let source =
        open_file(&args.pcap).with_context(|| format!("cannot open {}", args.pcap.display()))?;
    // `take(n)` — адаптер итератора «не больше n элементов»; отсутствие лимита выражено как
    // usize::MAX. Работает прямо на Box<dyn Iterator>.
    for item in source.take(args.limit.unwrap_or(usize::MAX)) {
        let raw = item?;
        match decode(raw.link, &raw.data) {
            Ok(pkt) => {
                // match возвращает кортеж (название, описание). `&pkt.transport` — сопоставляем
                // по ссылке, ничего не перемещая.
                let (proto, info) = match &pkt.transport {
                    Transport::Tcp(t) => (
                        "tcp",
                        format!(
                            "{}->{} [{}] seq={} len={}",
                            t.src_port,
                            t.dst_port,
                            t.flags,
                            t.seq,
                            t.payload.len()
                        ),
                    ),
                    Transport::Udp(u) => (
                        "udp",
                        format!("{}->{} len={}", u.src_port, u.dst_port, u.payload.len()),
                    ),
                    Transport::Icmp(i) => ("icmp", i.describe(pkt.ip.src.is_ipv6()).to_string()),
                    Transport::Other => ("ip", format!("proto={}", pkt.ip.proto)),
                };
                println!(
                    "{}  {:<4} {} > {}  ttl={}  {}",
                    raw.ts, proto, pkt.ip.src, pkt.ip.dst, pkt.ip.ttl, info
                );
            }
            // Битый или неподдерживаемый пакет не прерывает вывод — печатаем причину (Display
            // сгенерирован thiserror) и идём дальше.
            Err(e) => println!("{}  ?    {e}", raw.ts),
        }
    }
    Ok(())
}

// Две версии функции `live` под противоположными условиями `cfg`: в сборку попадает ровно одна.
// Вызывающий код в main не меняется.
#[cfg(feature = "live")]
fn live(args: LiveArgs) -> anyhow::Result<()> {
    use flagsight_capture::live::LiveCapture;

    // Флаг остановки, общий для четырёх владельцев: этой функции, обработчика Ctrl-C, потока
    // захвата и (с этапа 2) потока перезагрузки правил. `Arc::clone` не копирует флаг, а
    // увеличивает счётчик ссылок (лекция 7; лонгрид 11).
    //
    // Обработчик сигнала выполняется в отдельном потоке (его создаёт крейт ctrlc), поэтому
    // замыкание обязано быть `move` (забирает свой Arc внутрь себя) и `Send + 'static` (не держит
    // ссылок на стек main). Единственное, что оно делает, — атомарно записывает true; обычный
    // bool так менять из другого потока нельзя — это была бы гонка данных, и компилятор её не
    // пропустит (лекция 10, Send и Sync; лекция 14, атомики).
    let stop = Arc::new(AtomicBool::new(false));
    let handler_stop = Arc::clone(&stop);
    ctrlc::set_handler(move || handler_stop.store(true, Ordering::Relaxed))?;

    // Движок и поток перезагрузки правил. Перезагрузчик получает свои копии двух Arc: ячейки с
    // движком и флага остановки.
    let engine: SharedEngine = Arc::new(RwLock::new(Arc::new(analysis::load_engine(&args.rules)?)));
    // Перезагрузчик получает копию всех опций правил (этап 3) и свои копии двух Arc.
    let reloader =
        analysis::spawn_reloader(args.rules.clone(), Arc::clone(&engine), Arc::clone(&stop));
    // `args.filter.as_deref()` превращает Option<String> в Option<&str>, не забирая строку.
    let capture = LiveCapture::open(&args.interface, args.filter.as_deref(), Arc::clone(&stop))
        .with_context(|| format!("cannot capture on {}", args.interface))?;
    // Служебные сообщения идут в stderr (eprintln!), данные — в stdout. Поэтому `flagsight live
    // --json > alerts.jsonl` запишет в файл только JSON.
    eprintln!("capturing on {}, press Ctrl-C to stop", args.interface);

    // С этапа 2 живой режим не печатает таблицу потоков, а анализирует соединения и выводит
    // срабатывания — сразу, как только соединение завершилось и было проверено.
    let min = Severity::from(args.min_severity);
    let mut collector = Collector::default();
    let stats = analysis::analyze(
        // LiveCapture упаковывается в тот же Box<dyn Iterator + Send>, что и чтение файла:
        // конвейеру всё равно, какой источник.
        Box::new(capture),
        pipeline::flow_config(&args.table),
        // Живой захват: если пакетов нет, время всё равно идёт — конвейер раз в секунду сам
        // проверяет таблицу на простаивающие потоки (см. pipeline::Clock::Wall).
        Clock::Wall,
        &engine,
        analysis::worker_count(args.workers),
        |result| {
            // Фильтр по порту сервера: соединения с других портов не печатаются и не попадают в
            // отчёт (но анализ они уже прошли и в статистике клиентов учтены).
            if args.port.is_some_and(|p| result.flow.server.port != p) {
                return;
            }
            // С `--json` каждое срабатывание печатается одной строкой JSON (JSON Lines). Ошибка
            // сериализации внутри emit_alerts печатается как предупреждение: замыкание возвращает
            // (), `?` в нём недоступен.
            emit_alerts(&result.alerts, min, args.json);
            collector.add(result);
        },
    )?;
    // Захват мог закончиться и без Ctrl-C (ошибка интерфейса). Поднимаем флаг сами, чтобы поток
    // перезагрузки вышел из цикла, и ждём его; он проверяет флаг раз в 2 секунды, поэтому выход
    // может занять до двух секунд.
    stop.store(true, Ordering::Relaxed);
    if reloader.join().is_err() {
        eprintln!("warning: rules reloader panicked");
    }
    collector.sort();
    output::print_alert_summary(&collector);
    output::print_stats(&stats, collector.flows.len());
    if let Some(path) = &args.report {
        // В живом режиме цепочки не строятся: `&[]` — пустой срез.
        report::write(path, &stats, &collector, &[])?;
        eprintln!("report written to {}", path.display());
    }
    Ok(())
}

// Заглушка для сборки без libpcap: команда существует, но объясняет, почему не работает. `_args`
// — подчёркивание гасит предупреждение о неиспользуемом параметре.
#[cfg(not(feature = "live"))]
fn live(_args: LiveArgs) -> anyhow::Result<()> {
    bail!("flagsight was built without the `live` feature")
}

#[cfg(feature = "live")]
fn interfaces() -> anyhow::Result<()> {
    for name in flagsight_capture::live::LiveCapture::interfaces()? {
        println!("{name}");
    }
    Ok(())
}

#[cfg(not(feature = "live"))]
fn interfaces() -> anyhow::Result<()> {
    bail!("flagsight was built without the `live` feature")
}
