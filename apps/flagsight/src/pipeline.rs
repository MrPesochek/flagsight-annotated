//! Конвейер обработки: два потока ОС, соединённые каналом.
//!
//!    поток захвата                       главный поток
//!    источник (файл / интерфейс)
//!         | RawPacket                    decode -> FlowTable -> завершённые Flow -> on_flow
//!         `------> sync_channel(4096) ------^
//!
//! Зачем два потока. Чтение (диск, сеть) и анализ (разбор, сборка TCP, gzip) — независимые
//! работы; разнеся их, мы задействуем два ядра, а при живом захвате это ещё и защита от потерь:
//! пока анализ занят тяжёлым потоком, пакеты не теряются в буфере ядра, а ждут в канале.
//!
//! Почему канал, а не общая структура под `Arc<Mutex<...>>`. Данные текут в одну сторону, и
//! каждый пакет в каждый момент имеет ровно одного владельца: `send` перемещает (move) RawPacket
//! в канал, `recv` — из канала получателю. Общего изменяемого состояния нет вообще — нечего
//! блокировать, гонки невозможны по построению (лекция 10: каналы mpsc и слайд про рефлекторный
//! `Arc<Mutex>` как антипаттерн).
//!
//! Часы. Простаивающие потоки закрываются по таймауту, и «сейчас» для этой проверки берётся из
//! одного из двух источников (`Clock`). При чтении файла это время пакетов: вчерашний дамп
//! разбирается так, будто идёт вчера. В живом захвате этого мало: если сеть замолчала, новых
//! пакетов нет, время пакетов стоит, и последний поток висел бы в таблице до Ctrl-C. Поэтому в
//! живом режиме главный поток ждёт пакет не дольше секунды (`recv_timeout`) и по таймауту сам
//! продвигает время (`Analyzer::tick`).

use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flagsight_capture::{CaptureError, PacketSource, RawPacket};
use flagsight_flow::{Flow, FlowConfig, FlowTable};
use flagsight_proto::{ParseError, Timestamp, decode};

use crate::cli::TableArgs;

// Ёмкость канала в пакетах — см. комментарий у spawn_capture.
const CHANNEL_CAPACITY: usize = 4096;
// Как часто (по часам конвейера) проверять таблицу на простаивающие потоки.
const EXPIRE_EVERY: Duration = Duration::from_secs(5);
// Сколько главный поток ждёт пакет в живом режиме, прежде чем проверить таймауты без пакета.
const TICK: Duration = Duration::from_secs(1);

// Счётчики для итоговой строки: всего пакетов, разобрано, пропущено (не IP), битых, байт. С этапа 2
// структура ещё и сериализуется (derive Serialize) — она попадает в JSON-отчёт как раздел `stats`.
#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub struct Stats {
    pub packets: u64,
    pub decoded: u64,
    pub skipped: u64,
    pub malformed: u64,
    pub bytes: u64,
}

// Перевод аргументов CLI в настройки таблицы. `..FlowConfig::default()` — остальные поля взять из
// значения по умолчанию (синтаксис обновления структуры).
pub fn flow_config(args: &TableArgs) -> FlowConfig {
    FlowConfig {
        idle_timeout: Duration::from_secs(args.idle_timeout),
        max_stream_bytes: args.max_stream_mb * 1024 * 1024,
        ..FlowConfig::default()
    }
}

// Запускает поток захвата и возвращает принимающий конец канала и JoinHandle (ручку для ожидания
// потока).
pub fn spawn_capture(
    source: PacketSource,
) -> (Receiver<Result<RawPacket, CaptureError>>, JoinHandle<()>) {
    // `sync_channel(N)` — ОГРАНИЧЕННЫЙ канал: когда в нём N элементов, `send` блокируется, пока
    // получатель не освободит место. Это backpressure («обратное давление»): быстрый читатель
    // файла не может обогнать медленный анализ больше чем на 4096 пакетов. С обычным `channel()`
    // (неограниченным) чтение гигабайтного pcap шло бы быстрее анализа, и весь файл оказался бы в
    // памяти в виде очереди.
    let (tx, rx) = sync_channel(CHANNEL_CAPACITY);
    // `thread::spawn` требует замыкание `Send + 'static`: оно не может ссылаться на локальные
    // переменные вызывающей функции, потому что поток может её пережить. Ключевое слово `move`
    // переносит `source` и `tx` ВНУТРЬ замыкания — поток становится их владельцем. Здесь и нужен
    // `+ Send` в типе PacketSource: без него компилятор не позволил бы передать источник в другой
    // поток (лекция 10, Send и Sync).
    let handle = thread::spawn(move || {
        for item in source {
            // Запоминаем признак ошибки ДО отправки: `send(item)` забирает владение, после него к
            // item обращаться нельзя.
            let failed = item.is_err();
            // Два условия остановки. `send` возвращает Err, только если получатель уничтожен
            // (главный поток закончил работу) — слать дальше некому. `failed` — источник выдал
            // ошибку: передаём её получателю и прекращаем чтение.
            //
            // Когда цикл заканчивается, замыкание завершается, `tx` уничтожается (drop), канал
            // закрывается — получатель узнаёт об этом по концу итерации. Отдельного сообщения
            // «конец данных» не нужно: закрытие канала выражено через владение.
            if tx.send(item).is_err() || failed {
                break;
            }
        }
    });
    (rx, handle)
}

// Однопоточная часть конвейера: таблица потоков + статистика. Вынесена из `run` в отдельную
// структуру, чтобы её можно было кормить пакетами напрямую, без потоков и каналов.
//
// `last_expire` — когда (по часам конвейера) таблица проверялась в последний раз. `last_packet` —
// пара «время последнего пакета по его метке / момент по монотонным часам, когда мы его
// обработали»; по ней `tick` вычисляет, сколько сейчас времени «в шкале пакетов». None — пакетов
// ещё не было.
pub struct Analyzer {
    table: FlowTable,
    stats: Stats,
    last_expire: Timestamp,
    last_packet: Option<(Timestamp, Instant)>,
}

impl Analyzer {
    pub fn new(config: FlowConfig) -> Self {
        Self {
            table: FlowTable::new(config),
            stats: Stats::default(),
            last_expire: Timestamp::default(),
            last_packet: None,
        }
    }

    // Обрабатывает один сырой пакет и возвращает завершившиеся потоки.
    //
    // Обратите внимание на времена жизни: `decode(raw.link, &raw.data)` возвращает Packet,
    // заимствующий `raw`; он живёт только внутри ветки match и исчезает до выхода из функции.
    // Таблица скопировала из него всё нужное.
    pub fn feed(&mut self, raw: &RawPacket) -> Vec<Flow> {
        self.stats.packets += 1;
        self.stats.bytes += u64::from(raw.orig_len);
        // `Instant::now()` — монотонные часы: они не прыгают при переводе системного времени,
        // поэтому годятся для измерения промежутков.
        self.last_packet = Some((raw.ts, Instant::now()));
        let mut finished = match decode(raw.link, &raw.data) {
            Ok(packet) => {
                self.stats.decoded += 1;
                self.table.process(raw.ts, &packet)
            }
            // Вот зачем ошибка парсера — enum: «не наш протокол» (ARP и т.п.) и «битый пакет»
            // считаются раздельно. `{ .. }` — поля варианта не интересуют. Ни одна ошибка разбора
            // не останавливает программу.
            Err(ParseError::Unsupported { .. }) => {
                self.stats.skipped += 1;
                Vec::new()
            }
            Err(_) => {
                self.stats.malformed += 1;
                Vec::new()
            }
        };
        // Периодически закрываем простаивающие потоки. Пока пакеты идут, часами служит их
        // время — одинаково для файла и живого захвата.
        finished.extend(self.expire_at(raw.ts));
        finished
    }

    // Вызывается в живом режиме, когда за TICK не пришло ни одного пакета. Время «сейчас»
    // получаем так: метка последнего пакета + сколько прошло с его обработки по монотонным часам.
    // Системное время напрямую не используем: метки пакетов ставит ядро/libpcap, и смешивать их с
    // нашими часами надёжнее через разность, чем через абсолютные значения.
    //
    // `as_micros()` возвращает u128, Timestamp хранит u64 — `try_from` с запасным значением
    // вместо `as` (который молча обрезал бы) и вместо unwrap. `saturating_add` — сложение без
    // переполнения: при любом входе получится корректная метка, а не паника.
    //
    // До первого пакета делать нечего: таблица пуста.
    pub fn tick(&mut self) -> Vec<Flow> {
        let Some((ts, seen_at)) = self.last_packet else {
            return Vec::new();
        };
        let elapsed = u64::try_from(seen_at.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.expire_at(Timestamp(ts.0.saturating_add(elapsed)))
    }

    // Общая часть feed и tick: не чаще раза в EXPIRE_EVERY просим таблицу закрыть потоки,
    // молчащие дольше таймаута. Обход всей таблицы на каждый пакет был бы слишком дорог.
    fn expire_at(&mut self, now: Timestamp) -> Vec<Flow> {
        if now.since(self.last_expire) < EXPIRE_EVERY {
            return Vec::new();
        }
        self.last_expire = now;
        self.table.expire(now)
    }

    // `self` по значению: метод ПОТРЕБЛЯЕТ анализатор. После finish им нельзя пользоваться —
    // ошибка компиляции, а не «использование после завершения». Возвращает оставшиеся потоки и
    // итоговую статистику.
    pub fn finish(mut self) -> (Vec<Flow>, Stats) {
        (self.table.drain(), self.stats)
    }
}

// Откуда конвейер берёт текущее время для таймаутов.
//   Capture — только из меток пакетов (чтение файла): главный поток просто ждёт следующий пакет.
//   Wall    — из меток пакетов, а в тишине — по настоящим часам (живой захват).
// Enum вместо `bool`: вызов `run(.., Clock::Wall, ..)` читается без заглядывания в сигнатуру, в
// отличие от `run(.., true, ..)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    Capture,
    Wall,
}

// Собирает конвейер целиком.
//
// `mut on_flow: impl FnMut(Flow)` — обобщённый параметр-замыкание: FnMut означает, что его можно
// вызывать много раз и оно может менять захваченные переменные (например, пополнять вектор).
// Каждому потоку передаётся владение: получатель волен сохранить его или уничтожить. Это
// статический полиморфизм: под каждое замыкание компилятор создаёт свою версию run, без
// виртуальных вызовов (лекция 4; лонгрид 05).
pub fn run(
    source: PacketSource,
    config: FlowConfig,
    clock: Clock,
    mut on_flow: impl FnMut(Flow),
) -> anyhow::Result<Stats> {
    let (rx, handle) = spawn_capture(source);
    let mut analyzer = Analyzer::new(config);
    // Раньше здесь был `for item in rx` — он блокируется до следующего пакета сколько угодно
    // долго, и в тишине таймауты не проверялись. Теперь ожидание зависит от часов:
    //   Capture — `recv()`: ждём без ограничения; Err означает, что отправитель уничтожен и
    //             канал пуст. Ошибку RecvError приводим (`map_err`) к варианту
    //             RecvTimeoutError::Disconnected, чтобы у обеих веток match был один тип.
    //   Wall    — `recv_timeout(TICK)`: ждём не дольше секунды. Его ошибка — enum из двух
    //             вариантов: Timeout (пакета нет, но канал жив) и Disconnected (канал закрыт).
    loop {
        let item = match clock {
            Clock::Capture => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Clock::Wall => rx.recv_timeout(TICK),
        };
        // Два вложенных Result: внешний — от канала (пришло ли что-нибудь), внутренний — от
        // источника (пакет или ошибка захвата). Образцы `Ok(Ok(..))` и `Ok(Err(..))` разбирают
        // оба уровня сразу; match исчерпывающий — все четыре случая перечислены.
        match item {
            // `for_each(&mut on_flow)` — передаём замыкание по изменяемой ссылке, чтобы не
            // отдавать его насовсем: оно понадобится ещё раз ниже.
            Ok(Ok(raw)) => analyzer.feed(&raw).into_iter().for_each(&mut on_flow),
            // Ошибка источника (оборванный файл, сбой интерфейса) не уничтожает уже собранное:
            // предупреждаем и переходим к завершению — потоки, накопленные до ошибки, всё равно
            // будут выданы.
            Ok(Err(e)) => {
                eprintln!("warning: capture stopped early: {e}");
                break;
            }
            // Секунда тишины в живом режиме: закрываем и сразу выдаём потоки, простоявшие дольше
            // таймаута. Именно эта ветка чинит «последний поток висит до Ctrl-C».
            Err(RecvTimeoutError::Timeout) => analyzer.tick().into_iter().for_each(&mut on_flow),
            // Поток захвата закончил работу (конец файла или Ctrl-C) и уничтожил отправителя.
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    // Вход закончился: выдаём все ещё открытые потоки.
    let (rest, stats) = analyzer.finish();
    rest.into_iter().for_each(&mut on_flow);
    // `join` ждёт завершения потока захвата. Err он возвращает, только если поток запаниковал, —
    // превращаем это в обычную ошибку приложения (лонгрид 09 «Что происходит после panic!»:
    // граница потока — одно из мест, где паника перехватывается).
    if handle.join().is_err() {
        anyhow::bail!("capture thread panicked");
    }
    Ok(stats)
}

// Этап 3: прочитать файл и вернуть ВСЕ его соединения одним вектором, по порядку номеров. Командам
// `learn`, `chain` и `ban` нужен весь дамп сразу: эталон и цепочки строятся по совокупности
// соединений, а не по одному. Цена — весь дамп в памяти; для живого захвата этот путь не годится.
pub fn collect_flows(
    path: &std::path::Path,
    args: &TableArgs,
) -> anyhow::Result<(Vec<Flow>, Stats)> {
    let source = flagsight_capture::open_file(path)
        // Два шага: CaptureError превращается в anyhow::Error, затем к ней добавляется контекст.
        // Это то же самое, что `.with_context(..)` в других местах, только записанное вручную.
        .map_err(anyhow::Error::from)
        .map_err(|e| e.context(format!("cannot open {}", path.display())))?;
    let mut flows = Vec::new();
    // Замыкание-приёмник складывает соединения в вектор — захватывает `flows` по `&mut`. После
    // возврата из `run` заимствование закончено, и вектор снова наш.
    let stats = run(source, flow_config(args), Clock::Capture, |flow| {
        flows.push(flow)
    })?;
    flows.sort_by_key(|f| f.id);
    Ok((flows, stats))
}
