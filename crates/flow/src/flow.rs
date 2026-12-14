//! Поток (flow) — всё, что известно об одном соединении: кто с кем, когда, сколько пакетов и
//! байт, параметры рукопожатия и сами данные в обе стороны.

use std::time::Duration;

use flagsight_proto::Timestamp;
use flagsight_proto::dns::DnsMessage;
use flagsight_proto::http::{looks_like_request, looks_like_response};
use flagsight_proto::tcp::TcpOptions;
use flagsight_proto::tls::looks_like_tls;

use crate::key::{Direction, Endpoint, L4};
use crate::reassembly::Reassembler;

// Параметры SYN-пакета: начальный TTL, размер окна, флаг DF, опции TCP. Вместе они образуют
// «отпечаток» сетевого стека отправителя (по ним различают ОС — так работает p0f). Сохраняем для
// будущих этапов: по отпечатку можно узнавать одного и того же атакующего.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynInfo {
    pub ttl: u8,
    pub window: u16,
    pub dont_fragment: bool,
    pub options: TcpOptions,
}

// Чем закончился поток: ещё открыт, закрыт штатно (FIN с обеих сторон), оборван (RST) или закрыт
// нами по таймауту/концу файла.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    Open,
    Closed,
    Reset,
    Expired,
}

// Прикладной протокол, определённый по содержимому.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppProto {
    Http,
    Tls,
    Dns,
    Unknown,
}

impl std::fmt::Display for AppProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Dns => "dns",
            Self::Unknown => "?",
        })
    }
}

// Запись «в такой-то момент в таком-то направлении поток вырос на len байт начиная со смещения
// offset». Байты TCP-потока сами по себе времени не несут; список чанков сохраняет хронологию —
// кто когда говорил. Сами данные чанк не хранит, только координаты в собранном потоке.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub dir: Direction,
    pub offset: usize,
    pub len: usize,
    pub ts: Timestamp,
}

// UDP-датаграмма с собственными данными: границы сообщений в UDP значимы, склеивать их в поток
// нельзя.
#[derive(Debug, Clone)]
pub struct Datagram {
    pub dir: Direction,
    pub ts: Timestamp,
    pub data: Vec<u8>,
}

// Массивы `[T; 2]` — значения по направлениям, индекс берётся из `Direction::index()` (0 — к
// серверу, 1 — к клиенту). `[Option<u8>; 2]` — TTL может быть ещё не известен для направления, в
// котором не было пакетов.
#[derive(Debug, Clone)]
pub struct Flow {
    pub id: u64,
    pub l4: L4,
    pub client: Endpoint,
    pub server: Endpoint,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub ttl: [Option<u8>; 2],
    pub client_syn: Option<SynInfo>,
    pub server_syn: Option<SynInfo>,
    pub fin: [bool; 2],
    pub state: FlowState,
    pub streams: [Reassembler; 2],
    pub chunks: Vec<Chunk>,
    pub datagrams: Vec<Datagram>,
}

impl Flow {
    // `limit` — предел размера потока в каждом направлении, передаётся в оба Reassembler.
    pub fn new(
        id: u64,
        l4: L4,
        client: Endpoint,
        server: Endpoint,
        ts: Timestamp,
        limit: usize,
    ) -> Self {
        Self {
            id,
            l4,
            client,
            server,
            first_seen: ts,
            last_seen: ts,
            packets: [0; 2],
            bytes: [0; 2],
            ttl: [None; 2],
            client_syn: None,
            server_syn: None,
            fin: [false; 2],
            state: FlowState::Open,
            streams: [Reassembler::new(limit), Reassembler::new(limit)],
            chunks: Vec::new(),
            datagrams: Vec::new(),
        }
    }

    // Направление пакета по его отправителю.
    pub fn direction_of(&self, src: Endpoint) -> Direction {
        if src == self.client {
            Direction::ToServer
        } else {
            Direction::ToClient
        }
    }

    // Собранные данные одного направления. Возвращается срез, заимствующий Flow: пока он жив,
    // поток нельзя изменить — borrow checker гарантирует, что HTTP-разбор не увидит данные,
    // меняющиеся под ним.
    pub fn stream(&self, dir: Direction) -> &[u8] {
        self.streams[dir.index()].data()
    }

    pub fn duration(&self) -> Duration {
        self.last_seen.since(self.first_seen)
    }

    // Записывает, что в момент `ts` поток вырос на `len` байт. Соседние чанки одного направления
    // склеиваются: приложению важны «реплики» диалога, а не то, как TCP порезал их на сегменты.
    pub fn record_chunk(&mut self, dir: Direction, offset: usize, len: usize, ts: Timestamp) {
        if len == 0 {
            return;
        }
        // let-chain (Rust 1.88, edition 2024): в одном условии и сопоставление с образцом (`if
        // let`), и обычные булевы проверки, использующие связанную переменную `last`. Раньше для
        // этого требовались вложенные if. `last_mut()` даёт изменяемую ссылку на последний
        // элемент вектора.
        if let Some(last) = self.chunks.last_mut()
            && last.dir == dir
            && last.offset + last.len == offset
        {
            last.len += len;
            return;
        }
        self.chunks.push(Chunk {
            dir,
            offset,
            len,
            ts,
        });
    }

    // Когда появился байт с данным смещением: ищем первый чанк этого направления, который его
    // покрывает. Нужно, чтобы приписать время HTTP-запросу, начинающемуся с этого смещения.
    // `map_or(default, f)` — значение по умолчанию, если ничего не нашлось.
    pub fn timestamp_at(&self, dir: Direction, offset: usize) -> Timestamp {
        self.chunks
            .iter()
            .filter(|c| c.dir == dir)
            .find(|c| offset < c.offset + c.len)
            .map_or(self.first_seen, |c| c.ts)
    }

    // Итератор пар (чанк, его байты) в хронологическом порядке — «сырой» диалог.
    //
    // `impl Iterator<...> + '_` в позиции результата: возвращаем «какой-то итератор» без имени
    // типа (его и невозможно написать — внутри замыкание). `'_` сообщает, что итератор заимствует
    // `self`. В отличие от `Box<dyn Iterator>` здесь нет ни аллокации, ни виртуальных вызовов:
    // конкретный тип известен компилятору (лекция 4 про impl Trait).
    pub fn segments(&self) -> impl Iterator<Item = (Chunk, &[u8])> + '_ {
        self.chunks.iter().map(|c| {
            let data = self.stream(c.dir);
            // Страховка от выхода за границы: срез строится через min, даже если координаты чанка
            // почему-то больше длины данных.
            let end = (c.offset + c.len).min(data.len());
            (*c, &data[c.offset.min(end)..end])
        })
    }

    // Определение прикладного протокола по первым байтам (а не по номеру порта: в CTF сервисы
    // висят на произвольных портах). Вычисляется по запросу, а не хранится: данные потока растут,
    // и ответ может измениться.
    pub fn app_proto(&self) -> AppProto {
        match self.l4 {
            L4::Tcp => {
                let up = self.stream(Direction::ToServer);
                let down = self.stream(Direction::ToClient);
                if looks_like_request(up) || looks_like_response(down) {
                    AppProto::Http
                } else if looks_like_tls(up) {
                    AppProto::Tls
                } else {
                    AppProto::Unknown
                }
            }
            L4::Udp => {
                // DNS: порт 53 либо первая датаграмма разбирается как DNS-сообщение, в котором
                // есть хотя бы один вопрос. Одного успешного разбора мало: заголовок DNS — это 12
                // байт без сигнатуры, и почти любая датаграмма со «счётчиком вопросов» 0 в нужных
                // байтах разбиралась «успешно», так что произвольный UDP-сервис на нестандартном
                // порту помечался как DNS. Настоящий запрос или ответ содержит секцию вопросов.
                // `is_ok_and` — «Ok и условие истинно»; сообщение `m` передаётся замыканию по
                // значению и уничтожается сразу после проверки.
                let is_dns = self.server.port == 53
                    || self.datagrams.first().is_some_and(|d| {
                        DnsMessage::parse(&d.data).is_ok_and(|m| !m.questions.is_empty())
                    });
                if is_dns {
                    AppProto::Dns
                } else {
                    AppProto::Unknown
                }
            }
        }
    }

    // Поток неполный, если хотя бы в одном направлении сработал предел или остались дыры.
    pub fn is_truncated(&self) -> bool {
        self.streams.iter().any(|s| s.truncated || s.gaps > 0)
    }
}
