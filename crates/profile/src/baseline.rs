//! Эталон чекера: набор отпечатков, собранных в начале игры, и решение «это чекер или нет».
//!
//! Как это работает целиком:
//! - Шаг 1. Обучение (`Learner`, команда `flagsight learn`). Берётся начало захвата — время, когда
//!   сеть между командами ещё закрыта и к сервису ходит только чекер. Клиент, который в ЗАПРОСЕ
//!   передаёт строку, похожую на флаг, — чекер: флаги в сервис кладёт только он. Все соединения с
//!   таких адресов превращаются в отпечатки и складываются в `Baseline`.
//! - Шаг 2. Сохранение. Эталон записывается в JSON (`checker.json`): его можно посмотреть глазами,
//!   поправить и использовать во всех следующих запусках.
//! - Шаг 3. Классификация (`Baseline::classify`). Отпечаток нового соединения сравнивается с каждым
//!   профилем; если лучшее сходство не ниже порога, вердикт — `Checker`.
//!
//! IP-адреса в эталоне записаны, но в классификации не участвуют: чекер, пришедший с нового адреса,
//! узнаётся по отпечатку (тест `learns_flag_putters_and_classifies_them`).

// BTreeSet — упорядоченное множество: адреса и порты в JSON идут по возрастанию, файл не меняется
// от запуска к запуску (у HashSet порядок случайный).
use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use flagsight_flow::{Direction, Flow};
use flagsight_proto::Timestamp;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::fingerprint::Fingerprint;

// Порог сходства по умолчанию. 0.85 от полного веса HTTP-отпечатка (13.5) — это расхождение не
// больше чем в одной «тяжёлой» примете. Меняется опцией `learn --threshold` или правкой JSON.
pub const DEFAULT_THRESHOLD: f64 = 0.85;

// Ошибки чтения и записи эталона — точный enum, как во всех библиотечных крейтах (лекция 5; лонгрид
// 07 «Ошибка как публичный контракт»). Два варианта отвечают на разные вопросы пользователя: «файл
// не открылся» или «файл открылся, но это не эталон».
//
// В каждом варианте два поля. `path` — какой файл: сама io::Error его не содержит («No such file or
// directory» без имени бесполезно). `source` — исходная ошибка; поле с таким именем thiserror
// автоматически возвращает из метода `Error::source()`, поэтому anyhow в приложении напечатает всю
// цепочку причин. `#[from]` здесь не используется намеренно: он требует, чтобы в варианте было
// только одно поле, а путь через `From` передать нельзя — поэтому ошибки строятся явно через
// `map_err`.
#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("cannot access {path}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is not a valid baseline file")]
    Format {
        path: PathBuf,
        source: serde_json::Error,
    },
}

// Один профиль чекера: отпечаток плюс статистика — сколько соединений с ним видели, с каких адресов
// и на какие порты. Статистика нужна человеку (понять, что это за профиль) и команде `ban` (адреса
// чекера).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub fingerprint: Fingerprint,
    pub flows: u64,
    pub ips: BTreeSet<IpAddr>,
    pub ports: BTreeSet<u16>,
}

// Эталон целиком. Именно эта структура лежит в `checker.json`: serde записывает поля под их
// именами. `Eq` вывести нельзя — внутри f64, у которого из-за NaN нет полного равенства; хватает
// PartialEq.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    pub threshold: f64,
    pub profiles: Vec<Profile>,
}

// Результат классификации — enum с данными (лекция 3): в каждом варианте только то, что имеет
// смысл. Для чекера — какой профиль совпал и насколько; для остальных — лучшее достигнутое сходство
// (видно, насколько клиент «почти чекер»).
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Checker { profile: String, score: f64 },
    Unknown { best: f64 },
}

impl Verdict {
    // `matches!` — макрос: true, если значение подходит под образец. `{ .. }` — «поля не важны».
    pub fn is_checker(&self) -> bool {
        matches!(self, Self::Checker { .. })
    }

    // Сходство из любого варианта. `*score` — копия f64 из-за ссылки.
    pub fn score(&self) -> f64 {
        match self {
            Self::Checker { score, .. } => *score,
            Self::Unknown { best } => *best,
        }
    }
}

// `Default` написан вручную, а не через derive: у derive порог был бы 0.0 (значение по умолчанию
// для f64), и чекером считался бы кто угодно.
impl Default for Baseline {
    fn default() -> Self {
        Self {
            threshold: DEFAULT_THRESHOLD,
            profiles: Vec::new(),
        }
    }
}

impl Baseline {
    // Чтение эталона. Обе операции возвращают чужие типы ошибок; `map_err` с замыканием превращает
    // их в свой вариант и добавляет путь. `|source| BaselineError::Io { path: .., source }` —
    // сокращённая запись поля: имя параметра совпадает с именем поля. `?` после первого шага
    // возвращает ошибку наружу; результат второго шага и есть результат функции — тип цели `Self`
    // serde узнаёт из сигнатуры.
    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let text = fs::read_to_string(path).map_err(|source| BaselineError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&text).map_err(|source| BaselineError::Format {
            path: path.to_path_buf(),
            source,
        })
    }

    // `to_string_pretty` — JSON с отступами: файл предназначен и для человека.
    pub fn save(&self, path: &Path) -> Result<(), BaselineError> {
        let text = serde_json::to_string_pretty(self).map_err(|source| BaselineError::Format {
            path: path.to_path_buf(),
            source,
        })?;
        fs::write(path, text).map_err(|source| BaselineError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    // Учесть соединение в эталоне: найти профиль с таким же идентификатором или создать новый.
    pub fn add(&mut self, flow: &Flow) {
        let fingerprint = Fingerprint::from_flow(flow);
        let id = fingerprint.id();
        // Сначала находим ИНДЕКС профиля, и только потом берём по нему `&mut`. Написать «найти
        // ссылку или добавить и вернуть ссылку» напрямую мешает borrow checker: изменяемая ссылка
        // из поиска считалась бы живой и в ветке, где мы добавляем элемент (лекция 8, «Проблемы
        // Borrow Checker»). Индекс — это просто число, он ничего не заимствует.
        let index = match self.profiles.iter().position(|p| p.id == id) {
            Some(i) => i,
            None => {
                self.profiles.push(Profile {
                    id,
                    fingerprint,
                    flows: 0,
                    ips: BTreeSet::new(),
                    ports: BTreeSet::new(),
                });
                self.profiles.len() - 1
            }
        };
        let profile = &mut self.profiles[index];
        profile.flows += 1;
        // `insert` в множество: повторный адрес или порт просто не добавится.
        profile.ips.insert(flow.client.ip);
        profile.ports.insert(flow.server.port);
    }

    // Вердикт для отпечатка: ищем самый похожий профиль.
    pub fn classify(&self, fingerprint: &Fingerprint) -> Verdict {
        let best = self
            .profiles
            .iter()
            // Ленивая цепочка: каждый профиль превращается в пару (профиль, сходство).
            .map(|p| (p, p.fingerprint.similarity(fingerprint)))
            // У f64 нет `Ord` (из-за NaN), поэтому `max()` недоступен; `total_cmp` задаёт полный
            // порядок на числах с плавающей точкой. Результат — Option: None, если профилей нет.
            .max_by(|a, b| a.1.total_cmp(&b.1));
        match best {
            // Ветка с условием (match guard): образец подошёл И сходство не ниже порога.
            Some((profile, score)) if score >= self.threshold => Verdict::Checker {
                profile: profile.id.clone(),
                score,
            },
            Some((_, score)) => Verdict::Unknown { best: score },
            None => Verdict::Unknown { best: 0.0 },
        }
    }

    // Все адреса чекера из всех профилей. `copied()` превращает итератор по `&IpAddr` в итератор по
    // значениям (IpAddr — Copy); `collect` в BTreeSet убирает повторы.
    pub fn checker_ips(&self) -> BTreeSet<IpAddr> {
        self.profiles
            .iter()
            .flat_map(|p| p.ips.iter().copied())
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }
}

// Обучение эталона. `flag` — шаблон флага; `until` — конец окна обучения (None — весь захват);
// `known_ips` — адреса чекера, известные заранее (`--checker-ip`): они нужны, если чекер в окне
// обучения флаги не клал или кладёт их по протоколу, который мы не разбираем.
#[derive(Debug, Clone)]
pub struct Learner {
    flag: Regex,
    until: Option<Timestamp>,
    known_ips: BTreeSet<IpAddr>,
}

impl Learner {
    pub fn new(
        flag: Regex,
        until: Option<Timestamp>,
        // `impl IntoIterator` в аргументе — «что угодно, по чему можно пройти и получить IpAddr»:
        // вектор, массив, множество, итератор. Тесты передают пустой массив `[]`, приложение —
        // итератор (лекция 4).
        known_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        Self {
            flag,
            until,
            known_ips: known_ips.into_iter().collect(),
        }
    }

    // Главная эвристика: соединение, в котором КЛИЕНТ передал строку формата флага. Флаг ищется в
    // сырых байтах потока «к серверу» (или в датаграммах клиента) — неважно, HTTP это или свой
    // протокол. Чекер кладёт флаг в запросе; атакующий флагов сервису не передаёт — он их оттуда
    // получает.
    pub fn puts_flags(&self, flow: &Flow) -> bool {
        self.flag.is_match(flow.stream(Direction::ToServer))
            || flow
                .datagrams
                .iter()
                .any(|d| d.dir == Direction::ToServer && self.flag.is_match(&d.data))
    }

    // Адреса чекера: известные заранее плюс адреса тех, кто клал флаги в окне обучения.
    pub fn checker_ips(&self, flows: &[Flow]) -> BTreeSet<IpAddr> {
        let mut ips = self.known_ips.clone();
        ips.extend(
            flows
                .iter()
                .filter(|f| self.in_window(f) && self.puts_flags(f))
                .map(|f| f.client.ip),
        );
        ips
    }

    // Обучение в два прохода. Сначала находим адреса чекера, затем берём ВСЕ их соединения в окне —
    // не только те, где клали флаг: чекер ещё и читает флаги, и проверяет другие сервисы, и у этих
    // соединений могут быть другие отпечатки (в демо-игре — HTTP-профиль и профиль текстового
    // сервиса).
    pub fn learn(&self, flows: &[Flow]) -> Baseline {
        let ips = self.checker_ips(flows);
        let mut baseline = Baseline::default();
        for flow in flows
            .iter()
            .filter(|f| self.in_window(f) && ips.contains(&f.client.ip))
        {
            baseline.add(flow);
        }
        baseline
    }

    // `is_none_or` — true, если границы нет (None) или условие выполнено. Соединение относится к
    // окну по времени своего начала.
    fn in_window(&self, flow: &Flow) -> bool {
        self.until.is_none_or(|until| flow.first_seen <= until)
    }
}

#[cfg(test)]
mod tests {
    use flagsight_flow::{Endpoint, L4};

    use super::*;

    // Тестовое соединение без SYN-пакета: только TTL и байты запроса.
    fn flow(ip: &str, ttl: u8, request: &[u8]) -> Flow {
        let client = Endpoint::new(ip.parse().unwrap(), 40000);
        let server = Endpoint::new("10.60.1.2".parse().unwrap(), 8080);
        let mut flow = Flow::new(1, L4::Tcp, client, server, Timestamp(0), 1 << 20);
        flow.ttl[0] = Some(ttl);
        flow.streams[0].push(1, request);
        flow
    }

    // Сценарий теста: чекер кладёт флаг (POST) и читает (GET) — оба соединения попадают в один
    // профиль (Content-Length — переменчивый заголовок и в порядок не входит). Третий клиент шлёт
    // тот же User-Agent, но у него другой TTL, другой порядок и регистр заголовков.
    #[test]
    fn learns_flag_putters_and_classifies_them() {
        let learner = Learner::new(Regex::new("[A-Z0-9]{31}=").unwrap(), None, []);
        let put = b"POST /n HTTP/1.1\r\nHost: x\r\nUser-Agent: checker\r\nContent-Length: 37\r\n\r\ntext=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let get = b"GET /n HTTP/1.1\r\nHost: x\r\nUser-Agent: checker\r\n\r\n";
        let evil = b"GET /n HTTP/1.1\r\nuser-agent: checker\r\nhost: x\r\n\r\n";
        let flows = vec![
            flow("10.10.10.1", 62, put),
            flow("10.10.10.1", 62, get),
            flow("10.60.5.2", 61, evil),
        ];

        let baseline = learner.learn(&flows);
        assert_eq!(baseline.checker_ips().len(), 1);
        assert_eq!(baseline.profiles.len(), 1);
        assert_eq!(baseline.profiles[0].flows, 2);

        // Чекер пришёл с нового адреса — узнан по отпечатку.
        let moved = flow("10.10.10.9", 62, get);
        assert!(
            baseline
                .classify(&Fingerprint::from_flow(&moved))
                .is_checker()
        );
        assert!(
            !baseline
                .classify(&Fingerprint::from_flow(&flows[2]))
                .is_checker()
        );
    }

    #[test]
    fn empty_baseline_knows_nobody() {
        let verdict = Baseline::default().classify(&Fingerprint::default());
        assert_eq!(verdict, Verdict::Unknown { best: 0.0 });
    }
}
