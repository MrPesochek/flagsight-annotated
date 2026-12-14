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

use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use flagsight_capture::{CaptureError, PacketSource, RawPacket};
use flagsight_flow::{Flow, FlowConfig, FlowTable};
use flagsight_proto::{ParseError, Timestamp, decode};

use crate::cli::TableArgs;

// Ёмкость канала в пакетах — см. комментарий у spawn_capture.
const CHANNEL_CAPACITY: usize = 4096;
// Как часто (по времени пакетов) проверять таблицу на простаивающие потоки.
const EXPIRE_EVERY: Duration = Duration::from_secs(5);

// Счётчики для итоговой строки: всего пакетов, разобрано, пропущено (не IP), битых, байт.
#[derive(Debug, Default, Clone, Copy)]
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
pub struct Analyzer {
    table: FlowTable,
    stats: Stats,
    last_expire: Timestamp,
}

impl Analyzer {
    pub fn new(config: FlowConfig) -> Self {
        Self {
            table: FlowTable::new(config),
            stats: Stats::default(),
            last_expire: Timestamp::default(),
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
        // Периодически закрываем простаивающие потоки. Часами служит время пакетов, поэтому
        // логика одинакова для файла и живого захвата.
        if raw.ts.since(self.last_expire) >= EXPIRE_EVERY {
            self.last_expire = raw.ts;
            finished.extend(self.table.expire(raw.ts));
        }
        finished
    }

    // `self` по значению: метод ПОТРЕБЛЯЕТ анализатор. После finish им нельзя пользоваться —
    // ошибка компиляции, а не «использование после завершения». Возвращает оставшиеся потоки и
    // итоговую статистику.
    pub fn finish(mut self) -> (Vec<Flow>, Stats) {
        (self.table.drain(), self.stats)
    }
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
    mut on_flow: impl FnMut(Flow),
) -> anyhow::Result<Stats> {
    let (rx, handle) = spawn_capture(source);
    let mut analyzer = Analyzer::new(config);
    // Receiver реализует IntoIterator: цикл блокируется в ожидании очередного элемента и
    // заканчивается сам, когда отправитель уничтожен и канал пуст.
    for item in rx {
        match item {
            // `for_each(&mut on_flow)` — передаём замыкание по изменяемой ссылке, чтобы не
            // отдавать его насовсем: оно понадобится ещё раз ниже.
            Ok(raw) => analyzer.feed(&raw).into_iter().for_each(&mut on_flow),
            // Ошибка источника (оборванный файл, сбой интерфейса) не уничтожает уже собранное:
            // предупреждаем и переходим к завершению — потоки, накопленные до ошибки, всё равно
            // будут выданы.
            Err(e) => {
                eprintln!("warning: capture stopped early: {e}");
                break;
            }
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
