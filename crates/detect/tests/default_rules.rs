//! Интеграционные тесты крейта detect: используют только публичный API и настоящие файлы —
//! `rules.yaml` из корня репозитория и демонстрационные дампы из `tests/data`.

// В тестах `unwrap` уместен: паника и есть способ сообщить о провале. Атрибут `#![...]` с
// восклицательным знаком действует на весь файл.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::sync::Mutex;

use flagsight_capture::open_file;
use flagsight_detect::features::KNOWN_FEATURES;
use flagsight_detect::{ClientTracker, Engine, RuleSet, Severity};
use flagsight_flow::{Flow, FlowConfig, FlowTable};
use flagsight_proto::decode;

// Корень репозитория относительно каталога крейта. `env!("CARGO_MANIFEST_DIR")` подставляется при
// компиляции, `concat!` склеивает литералы — получается `&'static str`.
fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

// Мини-конвейер этапа 1 без потоков ОС: прочитать файл, разобрать пакеты, собрать соединения.
// Сортировка по id делает порядок обработки (а значит, и статистику клиентов) предсказуемым.
fn flows(name: &str) -> Vec<Flow> {
    let mut table = FlowTable::new(FlowConfig::default());
    let mut flows = Vec::new();
    for raw in open_file(&root().join("tests/data").join(name)).unwrap() {
        let raw = raw.unwrap();
        flows.extend(table.process(raw.ts, &decode(raw.link, &raw.data).unwrap()));
    }
    flows.extend(table.drain());
    flows.sort_by_key(|f| f.id);
    flows
}

// Файл правил из репозитория обязан загружаться: сломанный rules.yaml ловится в CI, а не на игре.
#[test]
fn shipped_rules_file_is_valid() {
    let rules = RuleSet::load(&root().join("rules.yaml")).unwrap();
    assert!(rules.rules.len() >= 5);
}

// Сверка двух списков: всё, что выдаёт extract, должно быть в KNOWN_FEATURES — иначе правило на
// новый признак считалось бы опечаткой.
#[test]
fn every_extracted_feature_is_known() {
    let engine = Engine::new(RuleSet::empty()).unwrap();
    let clients = Mutex::new(ClientTracker::default());
    for flow in flows("stage1.pcap") {
        for subject in engine.extract(&flow, &clients) {
            for (name, _) in subject.features.iter() {
                assert!(
                    KNOWN_FEATURES.contains(&name),
                    "{name} missing from KNOWN_FEATURES"
                );
            }
        }
    }
}

// Утечка флага: свой формат флага задан прямо в YAML из одной строки.
#[test]
fn flag_in_response_is_critical() {
    let rules = RuleSet::from_yaml("flag_regex: 'TEAM[0-9]{3}_[A-Z]{21}='").unwrap();
    let engine = Engine::new(rules).unwrap();
    let clients = Mutex::new(ClientTracker::default());
    let flows = flows("stage1.pcap");
    let analysis = engine.analyze(&flows[1], &clients);
    let leak = &analysis.alerts[0];
    assert_eq!(leak.rule, "flag-in-response");
    assert_eq!(leak.severity, Severity::Critical);
    assert!(leak.message.contains("TEAM001_BBBBBBBBBBBBBBBBBBBBB="));
}

// Сквозной тест на демо-игре: каждая атака из сценария (см. tools/gen_demo.py) должна быть
// замечена, и именно у того клиента, который её провёл.
#[test]
fn game_attacks_are_detected() {
    let engine = Engine::new(RuleSet::load(&root().join("rules.yaml")).unwrap()).unwrap();
    let clients = Mutex::new(ClientTracker::default());
    let mut alerts = Vec::new();
    for flow in flows("game.pcap") {
        alerts.extend(engine.analyze(&flow, &clients).alerts);
    }
    // Замыкание захватывает `alerts` по ссылке; адрес клиента сравнивается по началу строки — порт
    // у каждого соединения свой.
    let fired = |rule: &str, client: &str| {
        alerts
            .iter()
            .any(|a| a.rule == rule && a.client.starts_with(client))
    };
    assert!(fired("sqli", "10.60.6.2:"));
    assert!(fired("path-traversal", "10.60.7.2:"));
    assert!(fired("dns-tunnel", "10.60.1.2:"));
    assert!(fired("flag-in-response", "10.60.5.2:"));
    assert!(fired("hint:sqli", "10.60.6.2:"));
    let leaks = alerts
        .iter()
        .filter(|a| a.rule == "flag-in-response")
        .count();
    // 13 утечек: 5 чтений заметки чекером по HTTP, 4 проверки vault чекером и 4 кражи атакующими
    // (две через IDOR, одна через SQLi в поиске, одна через vault).
    assert_eq!(leaks, 13);
}

// Этап 3: тот же дамп, но с эталоном чекера, обученным на первых двух минутах игры. Из 13 ответов с
// флагом 9 — чтения чекера (теперь `flag-to-checker`), и только 4 остаются утечками, все — в сеть
// команд-соперников (10.60.x.x). Чекер узнаётся и с нового адреса (10.10.10.7), которого в окне
// обучения не было.
#[test]
fn checker_reads_are_not_leaks_with_baseline() {
    let flows = flows("game.pcap");
    let flag = regex::bytes::Regex::new("[A-Z0-9]{31}=").unwrap();
    let until = flagsight_proto::Timestamp::from_parts(1_765_000_000 + 120, 0);
    // `[]` — пустой список заранее известных адресов чекера: всё находится по флагам в запросах.
    let baseline = flagsight_profile::Learner::new(flag, Some(until), []).learn(&flows);
    let engine = Engine::new(RuleSet::load(&root().join("rules.yaml")).unwrap())
        .unwrap()
        .with_baseline(baseline);
    let clients = Mutex::new(ClientTracker::default());
    let alerts: Vec<_> = flows
        .iter()
        .flat_map(|f| engine.analyze(f, &clients).alerts)
        .collect();
    let leaks: Vec<_> = alerts
        .iter()
        .filter(|a| a.rule == "flag-in-response")
        .collect();
    assert_eq!(leaks.len(), 4);
    assert!(leaks.iter().all(|a| a.client.starts_with("10.60.")));
    let to_checker = alerts
        .iter()
        .filter(|a| a.rule == "flag-to-checker")
        .count();
    assert_eq!(to_checker, 9);
}
