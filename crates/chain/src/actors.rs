//! Действующие лица (акторы) и их сессии.
//!
//! Актор — это «кто-то один»: все события, которые, по нашим признакам, сделал один участник.
//! Одного IP-адреса для этого мало: атакующий может ходить с нескольких адресов, а за одним адресом
//! (NAT) может быть несколько участников. Поэтому события связываются по ЛЮБОМУ общему ключу:
//! - одинаковый IP клиента;
//! - одинаковый токен сессии (cookie, Authorization) — один и тот же вошедший пользователь;
//! - одинаковый «богатый» отпечаток (кроме чекера) — один и тот же инструмент;
//! - пометка «чекер» — все события чекера считаются одним актором.
//!
//! Связь транзитивна: если A и B делят IP, а B и C — cookie, то A, B и C — один актор, хотя у A и C
//! общего ключа нет. Это задача о компонентах связности, и решает её структура «система
//! непересекающихся множеств» (union-find, DSU) — см. `DisjointSet` ниже.
//!
//! Затем события каждого актора делятся на сессии — отрезки непрерывной активности.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use crate::event::Event;

// Настройки группировки. Маленькая структура из Duration и bool — `Copy`.
#[derive(Debug, Clone, Copy)]
pub struct ChainConfig {
    // Пауза, после которой начинается новая сессия.
    pub idle_gap: Duration,
    // Связывать ли события по отпечатку. Выключают, если все команды пользуются одним и тем же
    // инструментом и отпечаток склеивает разных участников.
    pub link_by_fingerprint: bool,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            idle_gap: Duration::from_secs(30),
            link_by_fingerprint: true,
        }
    }
}

// Сессия — события одного актора подряд, без длинных пауз. Владеет своими событиями; сами события
// по-прежнему заимствуют у соединений — отсюда `'a`.
#[derive(Debug, Clone)]
pub struct Session<'a> {
    pub events: Vec<Event<'a>>,
}

// Актор: номер, все его адреса и отпечатки (BTreeSet — по порядку и без повторов), признак «это
// чекер» и сессии.
#[derive(Debug, Clone)]
pub struct Actor<'a> {
    pub id: usize,
    pub ips: BTreeSet<IpAddr>,
    pub fingerprints: BTreeSet<String>,
    pub is_checker: bool,
    pub sessions: Vec<Session<'a>>,
}

// Система непересекающихся множеств (union-find). Хранит разбиение чисел 0..n на группы и умеет две
// вещи: `find(x)` — назвать представителя группы, в которой лежит x; `union(a, b)` — слить группы a
// и b.
//
// Представление — лес деревьев в одном векторе: `parent[i]` — родитель элемента i; у корня
// `parent[i] == i`. Корень дерева и есть представитель группы. Два элемента в одной группе тогда и
// только тогда, когда у них один корень.
//
// Почему вектор индексов, а не узлы со ссылками друг на друга. Дерево, где узел указывает на
// родителя, в Rust потребовало бы `Rc<RefCell<..>>` или небезопасных указателей: на одного родителя
// ссылаются многие, и его надо менять. Индексы в `Vec<usize>` обходят это: «ссылка» — просто число,
// borrow checker видит один вектор с одним владельцем (о таких ограничениях — лекция 8, раздел
// «Проблемы Borrow Checker»; об узлах с общим владением — лекция 7). Заодно данные лежат в памяти
// подряд — это дружелюбно к кешу (лекция 9).
struct DisjointSet {
    parent: Vec<usize>,
}

impl DisjointSet {
    // Вначале каждый элемент — сам себе корень: n групп по одному элементу. `(0..len).collect()`
    // строит вектор `[0, 1, 2, ...]`.
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
        }
    }

    // Найти корень группы. Метод принимает `&mut self`, хотя по смыслу это запрос: попутно он
    // перестраивает дерево (сжатие путей).
    //
    // Два прохода. Первый поднимается от x до корня. Второй идёт тем же путём ещё раз и каждому
    // встреченному узлу записывает родителем сразу корень. После этого все узлы пути висят прямо на
    // корне, и следующие `find` для них — один шаг. Это и есть сжатие путей (path compression): без
    // него дерево могло бы вытянуться в цепочку, и поиск стоил бы O(n).
    //
    // Написано циклами, а не рекурсией: на длинной цепочке рекурсия могла бы переполнить стек.
    fn find(&mut self, x: usize) -> usize {
        let mut root = x;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        let mut node = x;
        while self.parent[node] != root {
            // Сначала запомнить, куда идти дальше, и только потом перезаписать родителя.
            let next = self.parent[node];
            self.parent[node] = root;
            node = next;
        }
        root
    }

    // Слить группы: корень одной становится ребёнком корня другой. Корнем остаётся меньший номер —
    // результат не зависит от порядка аргументов, и номер группы совпадает с её самым ранним
    // событием. Классическая оптимизация «объединение по рангу» здесь не делается; со сжатием путей
    // операции и так стоят в среднем O(log n), а событий в дампе — тысячи.
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[rb.max(ra)] = rb.min(ra);
        }
    }
}

// Сгруппировать события в акторов. Функция забирает вектор событий по значению (`Vec<Event<'a>>`) и
// раскладывает его по группам без копирования.
pub fn group_actors<'a>(events: Vec<Event<'a>>, config: &ChainConfig) -> Vec<Actor<'a>> {
    let mut set = DisjointSet::new(events.len());
    // Для каждого ключа помним номер ПЕРВОГО события с этим ключом. Все следующие события с тем же
    // ключом объединяются с ним — этого достаточно, попарно сравнивать события не нужно: один
    // проход, на каждое событие несколько обращений к хеш-таблице.
    let mut first_by_key: HashMap<String, usize> = HashMap::new();
    for (i, event) in events.iter().enumerate() {
        // Ключи разной природы лежат в одной таблице, поэтому у каждого префикс: `ip:`, `token:`,
        // `fp:` — иначе cookie со значением, похожим на адрес, совпала бы с адресом.
        let mut keys = vec![format!("ip:{}", event.flow.client.ip)];
        keys.extend(event.tokens.iter().map(|t| format!("token:{t}")));
        // По отпечатку связываем, только если он «богатый» и это не чекер: атакующий, скопировавший
        // почерк чекера не до конца, не должен склеиться с ним в одного актора.
        if config.link_by_fingerprint && event.rich_fingerprint && !event.is_checker {
            keys.push(format!("fp:{}", event.fingerprint));
        }
        // Все события чекера получают общий ключ и попадают в одну группу, с каких бы адресов он ни
        // ходил.
        if event.is_checker {
            keys.push("checker".to_string());
        }
        for key in keys {
            // `Some(&j)` — образец разбирает ссылку на число из таблицы и даёт само число. В ветке
            // None ключ перемещается в таблицу (`insert(key, i)`): строка не копируется.
            match first_by_key.get(&key) {
                Some(&j) => set.union(i, j),
                None => {
                    first_by_key.insert(key, i);
                }
            }
        }
    }

    // Раскладываем события по группам. `slot_of_root` переводит номер корня в номер группы в
    // `groups` — группы нумеруются в порядке первого появления, а события внутри остаются
    // упорядоченными по времени (их так отсортировал `collect_events`).
    let mut groups: Vec<Vec<Event<'a>>> = Vec::new();
    let mut slot_of_root: HashMap<usize, usize> = HashMap::new();
    // `into_iter()` — вектор потребляется, каждое событие перемещается в свою группу.
    for (i, event) in events.into_iter().enumerate() {
        let root = set.find(i);
        // Entry API: одно обращение к таблице вместо «проверить, потом вставить». Замыкание
        // выполняется, только если корня в таблице ещё нет: оно заводит новую группу и возвращает
        // её номер. Замыкание изменяет `groups` — захватывает его по `&mut`; это разрешено, потому
        // что `groups` и `slot_of_root` — разные переменные.
        let slot = *slot_of_root.entry(root).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[slot].push(event);
    }

    groups
        .into_iter()
        .enumerate()
        // Сводные поля считаются по ссылкам (`events.iter()`), и только последнее поле забирает
        // вектор целиком — порядок полей в инициализаторе здесь важен: после перемещения `events` в
        // `split_sessions` обратиться к нему уже нельзя.
        .map(|(id, events)| Actor {
            id,
            ips: events.iter().map(|e| e.flow.client.ip).collect(),
            fingerprints: events.iter().map(|e| e.fingerprint.clone()).collect(),
            // Актор — чекер, если чекером признано хотя бы одно его событие.
            is_checker: events.iter().any(|e| e.is_checker),
            sessions: split_sessions(events, config),
        })
        .collect()
}

// Разбить события актора на сессии. Новая сессия начинается, если:
// - с предыдущего события прошло больше `idle_gap` (по умолчанию 30 секунд);
// - это регистрация — с неё обычно начинается сценарий;
// - это вход, и перед ним не было регистрации (связка «регистрация, затем вход» — один сценарий).
//
// Это эвристика: эксплойт атакующего обычно каждый раунд проходит один и тот же сценарий с начала —
// «зарегистрироваться, войти, украсть». Граница по регистрации разделяет такие повторы, даже если
// они идут без пауз.
fn split_sessions<'a>(events: Vec<Event<'a>>, config: &ChainConfig) -> Vec<Session<'a>> {
    let mut sessions: Vec<Session<'a>> = Vec::new();
    for event in events {
        // Предыдущее событие — последнее событие последней сессии; его может не быть.
        let starts_new = match sessions.last().and_then(|s| s.events.last()) {
            None => true,
            Some(prev) => {
                // `since` возвращает Duration (с насыщением: отрицательной разницы не бывает).
                event.ts.since(prev.ts) > config.idle_gap
                    || event.is_register()
                    || (event.is_login() && !prev.is_register())
            }
        };
        if starts_new {
            sessions.push(Session { events: Vec::new() });
        }
        // К этому месту сессия всегда есть, но вместо `unwrap()` написан `if let`: в проекте unwrap
        // вне тестов запрещён линтером.
        if let Some(session) = sessions.last_mut() {
            session.events.push(event);
        }
    }
    sessions
}

#[cfg(test)]
mod tests {
    use super::*;

    // Транзитивность: 0-1 и 3-4 слиты, затем 1-4 — значит, 3 и 0 в одной группе; 2 остался один.
    #[test]
    fn disjoint_set_merges_transitively() {
        let mut set = DisjointSet::new(5);
        set.union(0, 1);
        set.union(3, 4);
        set.union(1, 4);
        assert_eq!(set.find(3), set.find(0));
        assert_ne!(set.find(2), set.find(0));
    }
}
