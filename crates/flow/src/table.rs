//! Таблица активных потоков: принимает пакеты по одному, раскладывает по соединениям и отдаёт
//! наружу ЗАВЕРШЁННЫЕ потоки.
//!
//! Жизненный цикл TCP-потока: создаётся по первому пакету (в идеале это SYN), накапливает данные,
//! завершается одним из способов: FIN от обеих сторон (Closed), RST (Reset), тишина дольше
//! idle_timeout или конец входных данных (Expired).
//!
//! После закрытия по FIN или RST ключ соединения ещё некоторое время помнится в `closed`
//! («надгробие», tombstone): запоздавшие сегменты уже закрытого соединения не должны порождать
//! новый поток-призрак.
//!
//! Ключевое решение по владению: завершённый поток УДАЛЯЕТСЯ из таблицы и возвращается
//! вызывающему по значению (`Vec<Flow>`). Таблица хранит только живые соединения, память не
//! растёт на долгом захвате, а потребитель получает полное владение потоком и может делать с ним
//! что угодно без блокировок и ссылок внутрь таблицы.

use std::collections::HashMap;
use std::time::Duration;

use flagsight_proto::tcp::{TcpFlags, TcpSegment};
use flagsight_proto::{Packet, Timestamp, Transport};

use crate::flow::{Datagram, Flow, FlowState, SynInfo};
use crate::key::{Direction, Endpoint, FlowKey, L4};

// Настройки: таймаут простоя, предел размера потока на направление, предел числа сохраняемых
// UDP-датаграмм.
#[derive(Debug, Clone, Copy)]
pub struct FlowConfig {
    pub idle_timeout: Duration,
    pub max_stream_bytes: usize,
    pub max_datagrams: usize,
}

// Ручная реализация Default (а не derive): значения по умолчанию не нулевые (лекция 4).
impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            idle_timeout: Duration::from_secs(60),
            max_stream_bytes: 16 * 1024 * 1024,
            max_datagrams: 1024,
        }
    }
}

// `HashMap<FlowKey, Flow>` — поиск потока по ключу за O(1) в среднем: на каждый пакет приходится
// один-два поиска.
//
// `closed` — надгробия: ключ соединения, закрытого по FIN/RST, и время его последнего пакета.
// Хранится только ключ и метка времени (несколько десятков байт), а не сам поток — он уже отдан
// потребителю. Записи живут не дольше idle_timeout и вычищаются в `expire`.
#[derive(Debug, Default)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    closed: HashMap<FlowKey, Timestamp>,
    next_id: u64,
    config: FlowConfig,
}

impl FlowTable {
    pub fn new(config: FlowConfig) -> Self {
        Self {
            flows: HashMap::new(),
            closed: HashMap::new(),
            next_id: 1,
            config,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    // Обрабатывает один разобранный пакет. Возвращает потоки, которые ИЗ-ЗА ЭТОГО пакета
    // завершились (обычно пустой вектор; пустой Vec не аллоцирует).
    //
    // `packet: &Packet<'_>` — пакет только заимствуется на время вызова. Всё, что нужно
    // сохранить, копируется внутрь потока. После возврата буфер пакета можно освобождать —
    // компилятор проверяет, что таблица не удержала ни одной ссылки на него.
    pub fn process(&mut self, ts: Timestamp, packet: &Packet<'_>) -> Vec<Flow> {
        match &packet.transport {
            Transport::Tcp(seg) => self.process_tcp(ts, packet, seg),
            Transport::Udp(udp) => {
                let src = Endpoint::new(packet.ip.src, udp.src_port);
                let dst = Endpoint::new(packet.ip.dst, udp.dst_port);
                self.process_udp(ts, packet.ip.ttl, src, dst, udp.payload);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    // Закрывает потоки, молчащие дольше таймаута. «Сейчас» задаёт вызывающий: при чтении файла
    // это время последнего пакета (таймауты одинаково работают и для вчерашнего дампа), а в живом
    // захвате во время тишины — время последнего пакета плюс прошедшее по монотонным часам (см.
    // `Analyzer::tick` в приложении). Сама таблица на часы компьютера не смотрит.
    //
    // Два шага вместо одного: сначала собираем ключи устаревших потоков в вектор, потом удаляем.
    // Удалять из HashMap во время итерации по ней нельзя: итератор держит неизменяемое
    // заимствование `self.flows`, а удаление требует изменяемого. Правило «либо много читателей,
    // либо один писатель» здесь спасает от порчи итератора (лекция 2).
    pub fn expire(&mut self, now: Timestamp) -> Vec<Flow> {
        let timeout = self.config.idle_timeout;
        // Заодно забываем устаревшие надгробия: `retain` оставляет только записи, для которых
        // замыкание вернуло true. Без этого `closed` рос бы на долгом захвате бесконечно.
        self.closed.retain(|_, t| now.since(*t) <= timeout);
        let stale: Vec<FlowKey> = self
            .flows
            .iter()
            .filter(|(_, f)| now.since(f.last_seen) > timeout)
            .map(|(k, _)| *k)
            .collect();
        stale
            .into_iter()
            // `filter_map` — одновременно map и filter: finish возвращает Option, и None
            // отбрасываются.
            .filter_map(|k| self.finish(&k, FlowState::Expired))
            .collect()
    }

    // Конец работы: завершить все оставшиеся потоки. HashMap не хранит порядок, поэтому результат
    // сортируется по id — вывод программы детерминирован.
    pub fn drain(&mut self) -> Vec<Flow> {
        let keys: Vec<FlowKey> = self.flows.keys().copied().collect();
        let mut flows: Vec<Flow> = keys
            .into_iter()
            .filter_map(|k| self.finish(&k, FlowState::Expired))
            .collect();
        flows.sort_by_key(|f| f.id);
        flows
    }

    // Удаляет поток из таблицы и «дооформляет» его: проставляет итоговое состояние (если он ещё
    // был Open) и сбрасывает отложенные сегменты (flush), записывая появившиеся байты как чанки.
    //
    // `self.flows.remove(key)?` — оператор `?` работает и с Option: если потока нет, функция
    // сразу вернёт None. `remove` возвращает значение по владению — поток «переезжает» из таблицы
    // в локальную переменную.
    fn finish(&mut self, key: &FlowKey, state: FlowState) -> Option<Flow> {
        let mut flow = self.flows.remove(key)?;
        if flow.state == FlowState::Open {
            flow.state = state;
        }
        // Соединение закрыто штатно (FIN с обеих сторон) или оборвано (RST) — ставим надгробие.
        // Для Expired не ставим: поток, закрытый по таймауту, может быть ещё жив, и его
        // следующий сегмент должен продолжить сборку в новом потоке, а не пропасть. `*key` —
        // FlowKey реализует Copy.
        if matches!(flow.state, FlowState::Closed | FlowState::Reset) {
            self.closed.insert(*key, flow.last_seen);
        }
        for dir in [Direction::ToServer, Direction::ToClient] {
            let offset = flow.streams[dir.index()].len();
            let added = flow.streams[dir.index()].flush();
            flow.record_chunk(dir, offset, added, flow.last_seen);
        }
        Some(flow)
    }

    // Есть ли свежее надгробие для ключа: соединение закрылось не раньше чем idle_timeout назад.
    // `is_some_and` — «Some и условие истинно» одним вызовом, без match.
    fn recently_closed(&self, key: &FlowKey, now: Timestamp) -> bool {
        self.closed
            .get(key)
            .is_some_and(|t| now.since(*t) <= self.config.idle_timeout)
    }

    // Порядковые номера потоков. `.max(1)` — номера начинаются с 1 даже у таблицы, созданной
    // через derive(Default), где next_id равен 0.
    fn allocate_id(&mut self) -> u64 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        id
    }

    // Обработка TCP-сегмента: найти или создать поток, обновить счётчики, запомнить SYN, отдать
    // данные в сборщик, отследить закрытие.
    fn process_tcp(
        &mut self,
        ts: Timestamp,
        packet: &Packet<'_>,
        seg: &TcpSegment<'_>,
    ) -> Vec<Flow> {
        let src = Endpoint::new(packet.ip.src, seg.src_port);
        let dst = Endpoint::new(packet.ip.dst, seg.dst_port);
        let key = FlowKey::new(L4::Tcp, src, dst);
        let mut finished = Vec::new();

        // Переиспользование портов: пришёл «чистый» SYN по ключу, на котором уже есть поток.
        // Новое ли это соединение с теми же адресами и портами (в CTF чекеры и эксплойты быстро
        // перебирают порты) — решаем по номеру ISN. Клиент, не дождавшись SYN+ACK, повторяет SYN
        // с ТЕМ ЖЕ seq; новое соединение выбирает ISN заново (случайно). Поэтому совпадение seq с
        // запомненным ISN клиента — ретрансмиссия, поток не трогаем; любое расхождение (в том
        // числе isn() == None, когда SYN мы раньше не видели) — новое соединение: старый поток
        // закрываем, новый создадим ниже.
        //
        // Прежнее условие («на ключе уже есть рукопожатие или данные») принимало каждый повтор
        // SYN за новое соединение и дробило одно соединение на несколько потоков.
        let reused = seg.flags.is_syn()
            && self
                .flows
                .get(&key)
                .is_some_and(|f| f.streams[Direction::ToServer.index()].isn() != Some(seg.seq));
        if reused {
            // `extend` принимает любой IntoIterator; Option — итератор из нуля или одного
            // элемента, поэтому Option<Flow> добавляется в вектор без if let.
            finished.extend(self.finish(&key, FlowState::Closed));
        }

        // Потока ещё нет — создаём, но не по любому сегменту:
        //  - SYN (или SYN+ACK) всегда начинает поток и снимает надгробие: порты переиспользованы
        //    законно, это уже новое соединение;
        //  - пустые сегменты без SYN (например, запоздавший ACK после закрытия) поток не создают;
        //  - сегмент с данными по ключу, который недавно закрылся, — это ретрансмиссия или
        //    опоздавший пакет старого соединения. Раньше он создавал поток-призрак с обрывком
        //    данных; теперь отбрасывается.
        if !self.flows.contains_key(&key) {
            if seg.flags.has(TcpFlags::SYN) {
                self.closed.remove(&key);
            } else if seg.payload.is_empty() || self.recently_closed(&key, ts) {
                return finished;
            }
            // Кто клиент? Надёжный признак — SYN: его шлёт клиент (а SYN+ACK — сервер). Если
            // захват начался посреди соединения, остаётся эвристика: сервером считаем сторону с
            // меньшим номером порта (серверные порты обычно ниже эфемерных клиентских).
            let (client, server) = if seg.flags.is_syn() {
                (src, dst)
            } else if seg.flags.is_syn_ack() || seg.src_port < seg.dst_port {
                (dst, src)
            } else {
                (src, dst)
            };
            let id = self.allocate_id();
            let flow = Flow::new(
                id,
                L4::Tcp,
                client,
                server,
                ts,
                self.config.max_stream_bytes,
            );
            self.flows.insert(key, flow);
        }

        // Берём изменяемую ссылку на поток в таблице. Поток здесь гарантированно есть, но вместо
        // `unwrap()` (запрещён линтером) — let-else с безопасным выходом.
        //
        // Почему не entry API: при создании потока нужен `self.allocate_id()`, то есть `&mut
        // self` целиком, а entry уже держал бы изменяемое заимствование `self.flows`.
        // Последовательность contains_key -> insert -> get_mut чуть многословнее, зато
        // заимствования не пересекаются.
        let Some(flow) = self.flows.get_mut(&key) else {
            return finished;
        };
        let dir = flow.direction_of(src);
        let i = dir.index();
        flow.last_seen = ts;
        flow.packets[i] += 1;
        // usize -> u64: на поддерживаемых платформах расширение без потерь.
        flow.bytes[i] += seg.payload.len() as u64;
        // Запоминаем TTL первого пакета в каждом направлении.
        flow.ttl[i].get_or_insert(packet.ip.ttl);

        // SYN или SYN+ACK: сохраняем отпечаток и сообщаем сборщику начальный номер ISN.
        // `get_or_insert` не перезаписывает уже сохранённое (повторный SYN). match по направлению
        // выбирает, чьё это рукопожатие; `;` после match отбрасывает возвращаемую ссылку.
        if seg.flags.has(TcpFlags::SYN) {
            let info = SynInfo {
                ttl: packet.ip.ttl,
                window: seg.window,
                dont_fragment: packet.ip.dont_fragment,
                options: seg.options(),
            };
            match dir {
                Direction::ToServer => flow.client_syn.get_or_insert(info),
                Direction::ToClient => flow.server_syn.get_or_insert(info),
            };
            flow.streams[i].set_isn(seg.seq);
        }

        // Данные прямо в SYN (TCP Fast Open, RFC 7413; так же может поступить и самодельный
        // эксплойт). Флаг SYN сам занимает один номер последовательности, поэтому первый байт
        // данных такого сегмента имеет номер seq + 1, а не seq. Без поправки сборщик считал бы
        // сегмент начинающимся на байт раньше базы (ISN + 1) и отрезал бы первый байт данных.
        let data_seq = if seg.flags.has(TcpFlags::SYN) {
            seg.seq.wrapping_add(1)
        } else {
            seg.seq
        };
        // Длина потока до и после push даёт координаты нового чанка. Для сегмента, пришедшего не
        // по порядку, added = 0 — чанк появится позже, когда дыра закроется.
        let offset = flow.streams[i].len();
        let added = flow.streams[i].push(data_seq, seg.payload);
        flow.record_chunk(dir, offset, added, ts);

        // RST обрывает соединение немедленно. FIN закрывает только свою половину: поток завершён,
        // когда FIN пришли с обеих сторон.
        //
        // Заметьте игру с заимствованиями: `flow` — это `&mut` внутрь `self.flows`, а
        // `self.finish` требует `&mut self`. Это компилируется, потому что после вызова finish
        // переменная `flow` больше не используется, и компилятор считает её заимствование
        // законченным (non-lexical lifetimes).
        if seg.flags.has(TcpFlags::RST) {
            finished.extend(self.finish(&key, FlowState::Reset));
        } else if seg.flags.has(TcpFlags::FIN) {
            flow.fin[i] = true;
            if flow.fin.iter().all(|&f| f) {
                finished.extend(self.finish(&key, FlowState::Closed));
            }
        }
        finished
    }

    // UDP: соединений нет, «потоком» считаем обмен датаграммами между двумя парами адрес:порт.
    // Завершается только по таймауту или в конце работы.
    fn process_udp(
        &mut self,
        ts: Timestamp,
        ttl: u8,
        src: Endpoint,
        dst: Endpoint,
        payload: &[u8],
    ) {
        let key = FlowKey::new(L4::Udp, src, dst);
        if !self.flows.contains_key(&key) {
            // Та же эвристика: сервер — сторона с меньшим портом (ответ DNS идёт с порта 53).
            let (client, server) = if src.port < dst.port {
                (dst, src)
            } else {
                (src, dst)
            };
            let id = self.allocate_id();
            let flow = Flow::new(
                id,
                L4::Udp,
                client,
                server,
                ts,
                self.config.max_stream_bytes,
            );
            self.flows.insert(key, flow);
        }
        // Копируем число в локальную переменную ДО того, как взять `&mut` на поток: так не
        // возникает одновременного заимствования self.config и self.flows в одном выражении.
        let max_datagrams = self.config.max_datagrams;
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        let dir = flow.direction_of(src);
        let i = dir.index();
        flow.last_seen = ts;
        flow.packets[i] += 1;
        flow.bytes[i] += payload.len() as u64;
        flow.ttl[i].get_or_insert(ttl);
        if flow.datagrams.len() < max_datagrams {
            flow.datagrams.push(Datagram {
                dir,
                ts,
                // Копия данных в собственный Vec: буфер пакета не доживёт до конца потока.
                data: payload.to_vec(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use flagsight_proto::ip::{IpPacket, IpProto};

    use super::*;

    // Собирает TCP-пакет «руками», без байтов и парсера: клиент 10.0.0.1:40000, сервер
    // 10.0.0.2:80. `payload: &'static [u8]` — в тестах данные задаются литералами `b"..."`,
    // которые живут всю программу, поэтому и Packet получается `'static`.
    fn tcp(from_client: bool, flags: u8, seq: u32, payload: &'static [u8]) -> Packet<'static> {
        let (c, s) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let (src, dst, sp, dp) = if from_client {
            (c, s, 40000, 80)
        } else {
            (s, c, 80, 40000)
        };
        Packet {
            ip: IpPacket {
                src,
                dst,
                proto: IpProto::Tcp,
                ttl: 64,
                id: 0,
                dont_fragment: true,
                fragment: false,
                total_len: 0,
                payload: &[],
            },
            transport: Transport::Tcp(TcpSegment {
                src_port: sp,
                dst_port: dp,
                seq,
                ack: 0,
                flags: TcpFlags(flags),
                window: 1024,
                options_raw: &[],
                payload,
            }),
        }
    }

    // Два SYN с одним ISN (100) — ретрансмиссия: поток один, ничего не завершилось. Третий SYN с
    // другим ISN (999) — новое соединение на тех же портах: старый поток возвращается как
    // завершённый, в таблице снова один (уже новый).
    #[test]
    fn syn_retransmit_is_not_a_new_connection() {
        let mut t = FlowTable::new(FlowConfig::default());
        assert!(
            t.process(Timestamp(0), &tcp(true, TcpFlags::SYN, 100, b""))
                .is_empty()
        );
        assert!(
            t.process(Timestamp(1), &tcp(true, TcpFlags::SYN, 100, b""))
                .is_empty()
        );
        assert_eq!(t.len(), 1);
        let old = t.process(Timestamp(2), &tcp(true, TcpFlags::SYN, 999, b""));
        assert_eq!(old.len(), 1);
        assert_eq!(t.len(), 1);
    }

    // SYN с ISN 100 несёт "GET": эти байты имеют номера 101..103, следующий сегмент начинается со
    // 104. До исправления первый байт терялся и получалось "ET /".
    #[test]
    fn data_in_syn_keeps_first_byte() {
        let mut t = FlowTable::new(FlowConfig::default());
        t.process(Timestamp(0), &tcp(true, TcpFlags::SYN, 100, b"GET"));
        t.process(Timestamp(1), &tcp(true, TcpFlags::ACK, 104, b" /"));
        let flows = t.drain();
        assert_eq!(flows[0].stream(Direction::ToServer), b"GET /");
    }

    // Соединение закрыто двумя FIN, после чего приходит повтор сегмента с данными. Благодаря
    // надгробию он не создаёт новый поток: таблица остаётся пустой.
    #[test]
    fn late_segment_after_close_is_dropped() {
        let mut t = FlowTable::new(FlowConfig::default());
        t.process(Timestamp(0), &tcp(true, TcpFlags::SYN, 100, b""));
        t.process(Timestamp(1), &tcp(true, TcpFlags::ACK, 101, b"hi"));
        t.process(
            Timestamp(2),
            &tcp(true, TcpFlags::FIN | TcpFlags::ACK, 103, b""),
        );
        let closed = t.process(
            Timestamp(3),
            &tcp(false, TcpFlags::FIN | TcpFlags::ACK, 500, b""),
        );
        assert_eq!(closed.len(), 1);
        t.process(Timestamp(4), &tcp(true, TcpFlags::ACK, 101, b"hi"));
        assert!(t.is_empty());
    }
}
