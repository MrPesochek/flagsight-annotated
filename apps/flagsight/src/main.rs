//! Точка входа приложения `flagsight`: разбор командной строки и пять команд.
//!
//! `flows` — таблица соединений из pcap-файла; `show` — подробности одного соединения
//! (HTTP-обмены или сырые данные); `packets` — список пакетов, как в tcpdump; `live` — захват с
//! интерфейса в реальном времени; `interfaces` — список интерфейсов.
//!
//! Это единственный крейт, где используется `anyhow`. В библиотеках ошибки — точные enum
//! (thiserror), чтобы вызывающий мог их различать. В приложении ошибку уже никто не разбирает —
//! её показывают человеку, поэтому важнее удобство и контекст («не могу открыть такой-то файл»),
//! а не тип (лекция 5, слайды «thiserror для библиотек», «anyhow для приложений»).

// Модули бинарного крейта: cli — описание аргументов, output — печать, pipeline — потоки ОС и
// конвейер обработки.
mod cli;
mod output;
mod pipeline;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail};
use clap::Parser;
use flagsight_capture::open_file;
use flagsight_proto::{Transport, decode};

use crate::cli::{Cli, Command, FlowsArgs, LiveArgs, PacketsArgs, ShowArgs};
use crate::output::FlowSummary;
use crate::pipeline::Clock;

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

    // Флаг остановки, общий для трёх владельцев: этой функции, обработчика Ctrl-C и потока
    // захвата. `Arc::clone` не копирует флаг, а увеличивает счётчик ссылок (лекция 7; лонгрид
    // 11).
    //
    // Обработчик сигнала выполняется в отдельном потоке (его создаёт крейт ctrlc), поэтому
    // замыкание обязано быть `move` (забирает свой Arc внутрь себя) и `Send + 'static` (не держит
    // ссылок на стек main). Единственное, что оно делает, — атомарно записывает true; обычный
    // bool так менять из другого потока нельзя — это была бы гонка данных, и компилятор её не
    // пропустит (лекция 10, Send и Sync; лекция 14, атомики).
    let stop = Arc::new(AtomicBool::new(false));
    let handler_stop = Arc::clone(&stop);
    ctrlc::set_handler(move || handler_stop.store(true, Ordering::Relaxed))?;

    // `args.filter.as_deref()` превращает Option<String> в Option<&str>, не забирая строку.
    let capture = LiveCapture::open(&args.interface, args.filter.as_deref(), Arc::clone(&stop))
        .with_context(|| format!("cannot capture on {}", args.interface))?;
    // Служебные сообщения идут в stderr (eprintln!), данные — в stdout. Поэтому `flagsight live
    // --json > flows.jsonl` запишет в файл только JSON.
    eprintln!("capturing on {}, press Ctrl-C to stop", args.interface);
    if !args.json {
        output::print_header();
    }
    let mut count = 0usize;
    let stats = pipeline::run(
        // LiveCapture упаковывается в тот же Box<dyn Iterator + Send>, что и чтение файла:
        // конвейеру всё равно, какой источник.
        Box::new(capture),
        pipeline::flow_config(&args.table),
        // Живой захват: если пакетов нет, время всё равно идёт — конвейер раз в секунду сам
        // проверяет таблицу на простаивающие потоки (см. pipeline::Clock::Wall).
        Clock::Wall,
        |flow| {
            // В живом режиме поток печатается сразу, как только он завершился, — не дожидаясь
            // конца захвата.
            if args.port.is_some_and(|p| flow.server.port != p) {
                return;
            }
            count += 1;
            let summary = FlowSummary::from_flow(&flow);
            if args.json {
                match serde_json::to_string(&summary) {
                    Ok(line) => println!("{line}"),
                    // Замыкание возвращает (), `?` в нём использовать нельзя — ошибку
                    // сериализации печатаем и продолжаем работу.
                    Err(e) => eprintln!("warning: {e}"),
                }
            } else {
                summary.print_line();
            }
        },
    )?;
    output::print_stats(&stats, count);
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
