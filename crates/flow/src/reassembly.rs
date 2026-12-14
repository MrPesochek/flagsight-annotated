//! Сборка потока байтов TCP из сегментов (TCP stream reassembly) для ОДНОГО направления.
//!
//! TCP нумерует байты потока: поле seq в сегменте — номер его первого байта. Номера начинаются не
//! с нуля, а со случайного ISN (initial sequence number), который сторона объявляет в SYN. Сам
//! SYN «занимает» один номер, поэтому первый байт данных имеет номер ISN + 1.
//!
//! Сниффер видит сегменты как попало: не по порядку (разные маршруты), повторно (ретрансмиссия
//! после потери), с перекрытием (повтор другого размера). Задача — восстановить ровно тот поток,
//! который получило приложение.
//!
//! Алгоритм: `base` — номер seq, соответствующий смещению 0; `data` — уже собранный непрерывный
//! префикс потока; `pending` — сегменты «из будущего», перед которыми пока есть дыра. Для
//! сегмента считаем `offset = seq - base`:
//!    offset <= data.len()  ->  дописываем ту часть, которой ещё нет, и проверяем pending;
//!    offset >  data.len()  ->  перед сегментом дыра: откладываем в pending.
//!
//! Пример (base = 1001): приходят "world" с seq=1006, затем "hello" с seq=1001. Первый сегмент
//! имеет offset 5 при пустом data — уходит в pending. Второй имеет offset 0 — дописывается, data
//! = "hello"; теперь отложенный сегмент (offset 5) стыкуется, и data = "helloworld".

use std::collections::BTreeMap;

// Ограничение на число отложенных сегментов: иначе противник мог бы слать сегменты «из далёкого
// будущего» и бесконечно раздувать нам память.
const MAX_PENDING_SEGMENTS: usize = 1024;

// Состояние сборки одного направления.
//
// `pending: BTreeMap<usize, Vec<u8>>` — отложенные сегменты с ключом-смещением. BTreeMap, а не
// HashMap, потому что это упорядоченный словарь: нам постоянно нужен «сегмент с наименьшим
// смещением» (first_entry / pop_first), и дерево даёт его за O(log n), а из HashMap пришлось бы
// искать минимум перебором.
//
// `limit` — предел размера собранного потока (защита памяти); `truncated` — предел был достигнут
// или сегменты отбрасывались; `gaps` — сколько дыр так и не заполнилось к моменту закрытия
// потока.
//
// `isn` и `base` — не одно и то же. `base` есть всегда, когда пришёл хоть один сегмент (без SYN
// базой становится seq первого сегмента). `isn` заполняется ТОЛЬКО из настоящего SYN: по нему
// таблица отличает повтор того же SYN от нового соединения на тех же портах.
#[derive(Debug, Clone)]
pub struct Reassembler {
    isn: Option<u32>,
    base: Option<u32>,
    data: Vec<u8>,
    pending: BTreeMap<usize, Vec<u8>>,
    limit: usize,
    pub truncated: bool,
    pub gaps: u32,
}

impl Reassembler {
    pub fn new(limit: usize) -> Self {
        Self {
            isn: None,
            base: None,
            data: Vec::new(),
            pending: BTreeMap::new(),
            limit,
            truncated: false,
            gaps: 0,
        }
    }

    // Собранный поток отдаётся как срез: вызывающий читает, но не может изменить или забрать
    // вектор.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    // Пара len/is_empty: clippy требует is_empty у типа с публичным len.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn has_base(&self) -> bool {
        self.base.is_some()
    }

    // ISN, объявленный в SYN этого направления (None — SYN мы не видели). Читает его таблица
    // потоков: SYN с тем же номером — ретрансмиссия, с другим — новое соединение. Option<u32>
    // реализует Copy, поэтому возвращается копия, а не ссылка.
    pub fn isn(&self) -> Option<u32> {
        self.isn
    }

    // Вызывается, когда увидели SYN: первый байт данных будет иметь номер ISN + 1.
    //
    // `wrapping_add` — сложение по модулю 2^32. Номера seq — 32-битные и «заворачиваются» через
    // ноль (после 0xffffffff идёт 0), а ISN случаен и может оказаться у самой границы. Обычный
    // `+` в debug-сборке запаниковал бы на переполнении; wrapping_add явно говорит «переполнение
    // здесь — норма».
    //
    // Условие is_none: при повторном SYN (ретрансмиссии) базу не трогаем. Оно же означает, что
    // `isn` запоминается, только если SYN пришёл раньше данных: когда захват начался посреди
    // соединения и база уже взята из сегмента данных, isn остаётся None.
    pub fn set_isn(&mut self, isn: u32) {
        if self.base.is_none() {
            self.isn = Some(isn);
            self.base = Some(isn.wrapping_add(1));
        }
    }

    // Добавляет сегмент; возвращает, на сколько байт вырос непрерывный поток (0, если сегмент
    // отложен или целиком состоит из уже полученных данных).
    //
    // Второе условие раннего выхода — `self.truncated`: после достижения предела (или
    // переполнения pending) поток уже помечен как неполный, и принимать новые сегменты незачем.
    // Раньше такие сегменты продолжали копиться в `pending` (до 1024 штук на направление), хотя
    // дописать их было уже некуда, а в конце flush насчитывал по ним ложные «дыры». Теперь после
    // предела не буферизуется ничего: память на поток ограничена честно.
    pub fn push(&mut self, seq: u32, payload: &[u8]) -> usize {
        if payload.is_empty() || self.truncated {
            return 0;
        }
        // Если SYN мы не видели (захват начался посреди соединения), базой становится seq первого
        // увиденного сегмента. `get_or_insert` кладёт значение в Option, если там None, и
        // возвращает ссылку на содержимое; `*` копирует u32.
        let base = *self.base.get_or_insert(seq);
        // Затенение (shadowing): та же переменная-срез, но теперь её можно «укоротить» спереди —
        // меняется только локальный толстый указатель, данные не копируются.
        let mut payload = payload;
        // Арифметика номеров последовательности. `seq.wrapping_sub(base)` — разность по модулю
        // 2^32: она верна, даже если между base и seq номер «перевалил» через ноль. Пример: base
        // = 0xffff_fffe, seq = 2 -> разность 4, как и должно быть.
        //
        // Но та же формула для сегмента, который НАЧИНАЕТСЯ РАНЬШЕ base (старая ретрансмиссия),
        // даёт огромное число: «минус 2» по модулю 2^32 — это 4294967294. Различаем случаи по
        // половине диапазона: разность больше 2^31 считаем отрицательной (так же сравнивает
        // номера сам TCP).
        let mut offset = seq.wrapping_sub(base);
        if offset > u32::MAX / 2 {
            // Сегмент начинается на `behind` байт раньше базы. Если он целиком в прошлом —
            // игнорируем; иначе отрезаем старую голову и считаем, что он начинается со смещения
            // 0.
            let behind = base.wrapping_sub(seq) as usize;
            if behind >= payload.len() {
                return 0;
            }
            payload = &payload[behind..];
            offset = 0;
        }
        // u32 -> usize: расширение, потерь нет.
        let offset = offset as usize;

        let before = self.data.len();
        // Сегмент стыкуется с собранной частью или перекрывает её: дописываем новое и смотрим, не
        // закрылась ли дыра перед отложенными сегментами.
        if offset <= self.data.len() {
            self.append_at(offset, payload);
            self.drain_pending();
        // Перед сегментом дыра — откладываем. Entry API: `entry(offset).or_insert_with(...)`
        // вставляет копию данных, только если по этому смещению ещё ничего нет (повтор
        // отложенного сегмента не перезапишет первый). Замыкание вызывается лениво, то есть
        // `to_vec()` (аллокация) не выполняется для дубликатов.
        } else if self.pending.len() < MAX_PENDING_SEGMENTS {
            self.pending
                .entry(offset)
                .or_insert_with(|| payload.to_vec());
        } else {
            // Отложенных сегментов слишком много — этот выбрасываем и честно помечаем поток как
            // неполный.
            self.truncated = true;
        }
        self.data.len() - before
    }

    // Вызывается при закрытии потока: ждать недостающие сегменты больше нет смысла. Отложенные
    // сегменты дописываются по порядку смещений; каждая незаполненная дыра считается в `gaps`.
    // Данные при этом склеиваются «встык» — поток с gaps > 0 помечается как неполный.
    pub fn flush(&mut self) -> usize {
        let before = self.data.len();
        // `pop_first` вынимает запись с наименьшим ключом и передаёт владение вектором нам.
        while let Some((offset, segment)) = self.pending.pop_first() {
            if offset > self.data.len() {
                self.gaps += 1;
                self.append(&segment);
            } else {
                self.append_at(offset, &segment);
            }
        }
        self.data.len() - before
    }

    // После роста `data` проверяем отложенные сегменты: пока самый ранний из них начинается не
    // дальше конца собранной части — переносим его. Берём только первый элемент дерева: если не
    // подошёл он, остальные (с большими смещениями) тем более не подойдут.
    fn drain_pending(&mut self) {
        while let Some(entry) = self.pending.first_entry() {
            if *entry.key() > self.data.len() {
                break;
            }
            // `first_entry` даёт «занятую запись» — ручку, через которую можно посмотреть ключ и
            // удалить элемент без повторного поиска по дереву.
            let (offset, segment) = entry.remove_entry();
            self.append_at(offset, &segment);
        }
    }

    // Дописывает сегмент, начинающийся на смещении `offset` (не больше длины data). `overlap` —
    // сколько его первых байт у нас уже есть; дописываем только остаток. Так обрабатываются и
    // точные повторы (overlap >= длины сегмента — ничего не делаем), и частичные перекрытия. При
    // перекрытии побеждают данные, пришедшие первыми.
    fn append_at(&mut self, offset: usize, payload: &[u8]) {
        let overlap = self.data.len() - offset;
        if overlap < payload.len() {
            self.append(&payload[overlap..]);
        }
    }

    // Единственное место, где растёт `data`, поэтому предел размера проверяется здесь.
    // `saturating_sub` — вычитание без переполнения (не меньше нуля).
    fn append(&mut self, bytes: &[u8]) {
        let room = self.limit.saturating_sub(self.data.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        self.data.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_segments_after_syn() {
        let mut r = Reassembler::new(1024);
        r.set_isn(1000);
        assert_eq!(r.push(1001, b"GET "), 4);
        assert_eq!(r.push(1005, b"/flag"), 5);
        assert_eq!(r.data(), b"GET /flag");
    }

    // Тот самый пример из шапки модуля: первый push возвращает 0 (сегмент отложен), второй —
    // сразу 10.
    #[test]
    fn out_of_order_segment_waits_for_gap() {
        let mut r = Reassembler::new(1024);
        r.set_isn(0);
        assert_eq!(r.push(6, b"world"), 0);
        assert_eq!(r.push(1, b"hello"), 10);
        assert_eq!(r.data(), b"helloworld");
    }

    // Точный повтор ничего не добавляет; сегмент "cdef" со смещением 2 перекрывает "cd" и
    // добавляет только "ef".
    #[test]
    fn retransmits_and_overlaps_are_ignored() {
        let mut r = Reassembler::new(1024);
        r.set_isn(0);
        r.push(1, b"abcd");
        assert_eq!(r.push(1, b"abcd"), 0);
        assert_eq!(r.push(3, b"cdef"), 2);
        assert_eq!(r.data(), b"abcdef");
    }

    // ISN у самой границы u32: данные начинаются с номера u32::MAX - 1, второй сегмент уже имеет
    // seq = 0. Без wrapping-арифметики этот тест паниковал бы.
    #[test]
    fn sequence_wraparound() {
        let mut r = Reassembler::new(1024);
        r.set_isn(u32::MAX - 2);
        r.push(u32::MAX - 1, b"ab");
        r.push(0, b"cd");
        assert_eq!(r.data(), b"abcd");
    }

    // SYN не было: база берётся из первого сегмента (500). Ретрансмиссия, начинающаяся раньше
    // базы (498), обрезается спереди на 2 байта, а из остатка "xyz!" новым оказывается только
    // "!".
    #[test]
    fn midstream_start_and_old_retransmit() {
        let mut r = Reassembler::new(1024);
        r.push(500, b"xyz");
        assert_eq!(r.push(498, b"01xyz!"), 1);
        assert_eq!(r.data(), b"xyz!");
    }

    #[test]
    fn limit_truncates() {
        let mut r = Reassembler::new(4);
        r.push(0, b"abcdef");
        assert_eq!(r.data(), b"abcd");
        assert!(r.truncated);
    }

    // Предел 2 байта: "abc" обрезается до "ab", поток помечается truncated. Следующий сегмент «из
    // будущего» (seq 10) раньше попал бы в pending, а flush дописал бы его как дыру. Теперь push
    // возвращает 0, flush ничего не находит и ложная дыра не считается.
    #[test]
    fn nothing_is_buffered_after_limit() {
        let mut r = Reassembler::new(2);
        r.set_isn(0);
        r.push(1, b"abc");
        assert_eq!(r.push(10, b"zz"), 0);
        assert_eq!(r.flush(), 0);
        assert_eq!(r.gaps, 0);
    }

    #[test]
    fn flush_appends_after_gap() {
        let mut r = Reassembler::new(1024);
        r.set_isn(0);
        r.push(1, b"ab");
        r.push(10, b"zz");
        assert_eq!(r.flush(), 2);
        assert_eq!(r.gaps, 1);
        assert_eq!(r.data(), b"abzz");
    }
}
