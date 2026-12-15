//! Команда `ban` (этап 3): по результатам анализа сгенерировать правила файрвола.
//!
//!  flagsight ban game.pcap -b checker.json                    nftables, в stdout
//!  flagsight ban game.pcap -b checker.json --leaks            банить и за утечку флага
//!  flagsight ban game.pcap -b checker.json --format iptables  iptables + сигнатуры
//!
//! Программа ничего не блокирует сама: она печатает скрипт, который человек читает и применяет. В
//! A/D ошибочная блокировка дорога — закрыл доступ чекеру, и сервис считается упавшим (потеря очков
//! SLA в каждом раунде), — поэтому последнее слово остаётся за человеком.
//!
//! Главное правило генерации: адреса чекера РАЗРЕШАЮТСЯ ПЕРВЫМИ. Файрвол проверяет правила сверху
//! вниз, и первое сработавшее решение окончательно. Если чекер и атакующий видны с одного адреса
//! (NAT) или запрос чекера случайно содержит сигнатуру, чекер всё равно пройдёт. Пропустить атаку
//! дешевле, чем потерять чекер.
//!
//! Устройство: `plan` решает, КОГО и на каких портах блокировать (структура BanPlan), а `nftables`
//! и `iptables` только печатают план в нужном синтаксисе. Поэтому генераторы — чистые функции от
//! плана и проверяются тестами без дампа.

use std::collections::{BTreeMap, BTreeSet};
// Трейт нужен только ради методов (`writeln!` в String), по имени к нему не обращаются — `as _`
// импортирует его анонимно, не занимая имя `Write`.
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;

use flagsight_detect::{ClientTracker, Engine, Severity};
use flagsight_flow::Flow;
use flagsight_profile::Fingerprint;

use crate::analysis;
use crate::cli::{BanArgs, BanFormat};
use crate::pipeline;

// План блокировки. Все коллекции — BTree: вывод отсортирован, и скрипт получается одинаковым от
// запуска к запуску (удобно сравнивать версии).
#[derive(Debug, Default)]
pub struct BanPlan {
    pub checkers: BTreeSet<IpAddr>,
    // Атакующий -> за какие правила он забанен (для комментариев в скрипте).
    pub attackers: BTreeMap<IpAddr, BTreeSet<String>>,
    // Порты сервисов, на которых замечены атаки. Блокировка ограничена ими: остальной трафик с
    // адреса не затрагивается.
    pub ports: BTreeSet<u16>,
    // Имя правила -> сигнатура полезной нагрузки (из поля `signature` в rules.yaml).
    pub signatures: BTreeMap<String, String>,
}

pub fn run(args: BanArgs) -> anyhow::Result<()> {
    let engine = analysis::load_engine(&args.rules)?;
    // Без эталона защитить чекер нечем — предупреждаем: чекер читает флаги, и с `--leaks` он
    // оказался бы в списке на блокировку первым.
    if args.rules.baseline.is_none() {
        eprintln!("warning: no --baseline, the checker is not protected from bans");
    }
    let (flows, _) = pipeline::collect_flows(&args.pcap, &args.table)?;
    // Переменная `plan` заслоняет функцию `plan` начиная со следующей строки; в самой инициализации
    // справа имя ещё означает функцию.
    let plan = plan(
        &engine,
        &flows,
        analysis::load_baseline(&args.rules)?.as_ref(),
        args.leaks,
    );
    let script = match args.format {
        BanFormat::Nftables => nftables(&plan),
        BanFormat::Iptables => iptables(&plan),
    };
    match &args.output {
        Some(path) => {
            std::fs::write(path, script)?;
            eprintln!("ban script written to {}", path.display());
        }
        // Скрипт — в stdout (или в файл), итог — в stderr: вывод можно перенаправить прямо в `nft
        // -f -`.
        None => print!("{script}"),
    }
    eprintln!(
        "{} attacker(s) banned, {} checker address(es) allowed",
        plan.attackers.len(),
        plan.checkers.len()
    );
    Ok(())
}

// Составить план: прогнать все соединения через движок и собрать адреса для блокировки.
pub fn plan(
    engine: &Engine,
    flows: &[Flow],
    baseline: Option<&flagsight_profile::Baseline>,
    leaks: bool,
) -> BanPlan {
    let mut plan = BanPlan::default();
    // Адреса чекера: записанные в эталоне плюс адреса всех соединений, чей отпечаток
    // классифицирован как чекер, — так в список попадает чекер, сменивший адрес. Обратная сторона:
    // атакующий, сумевший повторить отпечаток чекера, тоже попадёт в разрешённые.
    if let Some(baseline) = baseline {
        plan.checkers.extend(baseline.checker_ips());
        plan.checkers.extend(
            flows
                .iter()
                .filter(|f| baseline.classify(&Fingerprint::from_flow(f)).is_checker())
                .map(|f| f.client.ip),
        );
    }
    // Движок требует `&Mutex<ClientTracker>` (см. Engine::analyze), хотя здесь поток один:
    // сигнатура у него одна на все режимы.
    let clients = Mutex::new(ClientTracker::default());
    for flow in flows {
        for alert in engine.analyze(flow, &clients).alerts {
            // Блокируем за срабатывание правила с `ban: true`, а с `--leaks` — ещё и за любую
            // утечку флага. Срабатывание `flag-to-checker` имеет уровень Info и сюда не попадает.
            let banned = alert.ban || (leaks && alert.severity == Severity::Critical);
            // Адрес чекера не блокируется никогда, что бы на нём ни сработало.
            if !banned || plan.checkers.contains(&flow.client.ip) {
                continue;
            }
            // Entry API: `entry(ip).or_default()` возвращает `&mut` на множество правил этого
            // адреса, создавая пустое при первом обращении.
            plan.attackers
                .entry(flow.client.ip)
                .or_default()
                .insert(alert.rule.clone());
            plan.ports.insert(flow.server.port);
            // По имени правила из срабатывания находим само правило и его сигнатуру. `and_then` —
            // потому что оба шага дают Option (правила может не быть — срабатывание встроенного
            // детектора; сигнатура необязательна).
            if let Some(signature) = engine
                .rules()
                .find(&alert.rule)
                .and_then(|r| r.signature.clone())
            {
                plan.signatures.insert(alert.rule.clone(), signature);
            }
        }
    }
    plan
}

fn port_list(ports: &BTreeSet<u16>) -> String {
    ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

// Напечатать именованное множество адресов nftables. `items: impl Iterator<Item = &'a IpAddr>` —
// принимается любой итератор по ссылкам на адреса (в вызовах это отфильтрованные итераторы по
// множеству и по ключам словаря). Время жизни `'a` объявлено у функции: оно говорит, что ссылки,
// которые выдаёт итератор, живут где-то снаружи (в плане), а не внутри функции.
fn nft_set<'a>(out: &mut String, name: &str, kind: &str, items: impl Iterator<Item = &'a IpAddr>) {
    let items: Vec<String> = items.map(|ip| ip.to_string()).collect();
    // В форматной строке `{{` и `}}` — это буквальные фигурные скобки.
    let _ = writeln!(out, "    set {name} {{");
    let _ = writeln!(out, "        type {kind}");
    // Пустое `elements = { }` — синтаксическая ошибка nft, поэтому для пустого множества строка не
    // печатается (проверяется тестом).
    if !items.is_empty() {
        let _ = writeln!(out, "        elements = {{ {} }}", items.join(", "));
    }
    let _ = writeln!(out, "    }}");
}

// Скрипт nftables. Он применяется командой `nft -f` целиком и атомарно: либо все правила, либо
// ничего.
pub fn nftables(plan: &BanPlan) -> String {
    let mut out = String::from("#!/usr/sbin/nft -f\n");
    let _ = writeln!(
        out,
        "# flagsight: {} attacker(s), {} checker address(es)",
        plan.attackers.len(),
        plan.checkers.len()
    );
    // В начале — комментарии для человека: кого и за что.
    for (ip, rules) in &plan.attackers {
        let _ = writeln!(
            out,
            "#   {ip}: {}",
            rules.iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    if !plan.signatures.is_empty() {
        out.push_str("# payload signatures need --format iptables (nft has no string match)\n");
    }
    // Приём для повторного запуска: «объявить таблицу (если её нет — создастся), удалить её,
    // создать заново». Просто `delete` упал бы при первом запуске, когда таблицы ещё нет. Семейство
    // `inet` — одна таблица для IPv4 и IPv6. Таблица своя, отдельная: скрипт не трогает чужие
    // правила, а отменить всё можно одной командой `nft delete table inet flagsight`.
    out.push_str("table inet flagsight\ndelete table inet flagsight\ntable inet flagsight {\n");
    // Четыре множества: чекер и атакующие, отдельно IPv4 и IPv6 — у множества nftables один тип
    // элементов.
    nft_set(
        &mut out,
        "checker4",
        "ipv4_addr",
        plan.checkers.iter().filter(|ip| ip.is_ipv4()),
    );
    nft_set(
        &mut out,
        "checker6",
        "ipv6_addr",
        plan.checkers.iter().filter(|ip| ip.is_ipv6()),
    );
    nft_set(
        &mut out,
        "attackers4",
        "ipv4_addr",
        plan.attackers.keys().filter(|ip| ip.is_ipv4()),
    );
    nft_set(
        &mut out,
        "attackers6",
        "ipv6_addr",
        plan.attackers.keys().filter(|ip| ip.is_ipv6()),
    );
    // Цепочка на входящие пакеты. Приоритет -10 — раньше стандартной цепочки filter (0); политика
    // accept — всё, что не запрещено явно, проходит.
    out.push_str(
        "    chain input {\n        type filter hook input priority -10; policy accept;\n",
    );
    // Чекер — первым правилом: до правил drop пакеты с его адресов уже не дойдут.
    out.push_str("        ip saddr @checker4 accept\n        ip6 saddr @checker6 accept\n");
    // Атакующие отбрасываются только на портах атакованных сервисов. Список портов один на всех:
    // каждый атакующий блокируется на объединении портов, а не только на своих.
    if !plan.ports.is_empty() {
        let ports = port_list(&plan.ports);
        let _ = writeln!(
            out,
            "        ip saddr @attackers4 tcp dport {{ {ports} }} drop"
        );
        let _ = writeln!(
            out,
            "        ip6 saddr @attackers6 tcp dport {{ {ports} }} drop"
        );
    }
    out.push_str("    }\n}\n");
    out
}

// Скрипт для iptables/ip6tables — обычный sh. В отличие от nft он умеет фильтровать по содержимому
// пакета (модуль `string`), поэтому сигнатуры попадают только сюда.
pub fn iptables(plan: &BanPlan) -> String {
    // `set -e` — скрипт останавливается на первой неудачной команде.
    let mut out = String::from("#!/bin/sh\nset -e\n");
    let _ = writeln!(
        out,
        "# flagsight: {} attacker(s), {} checker address(es)",
        plan.attackers.len(),
        plan.checkers.len()
    );
    // Своя цепочка FLAGSIGHT в обеих утилитах. `-N ... || -F ...`: создать цепочку, а если она уже
    // есть — очистить; `-C ... || -I ...`: проверить, что переход из INPUT уже стоит, иначе
    // вставить его первым правилом. Скрипт можно запускать повторно — правила не дублируются.
    for tool in ["iptables", "ip6tables"] {
        let _ = writeln!(
            out,
            "{tool} -N FLAGSIGHT 2>/dev/null || {tool} -F FLAGSIGHT"
        );
        let _ = writeln!(
            out,
            "{tool} -C INPUT -j FLAGSIGHT 2>/dev/null || {tool} -I INPUT -j FLAGSIGHT"
        );
    }
    // Замыкание выбирает утилиту по типу адреса. Имя `tool` то же, что у переменной цикла выше: та
    // уже вышла из области видимости, конфликта нет.
    let tool = |ip: &IpAddr| {
        if ip.is_ipv4() {
            "iptables"
        } else {
            "ip6tables"
        }
    };
    // Чекер — первыми правилами цепочки и с действием RETURN, а не ACCEPT: «выйти из нашей цепочки
    // и продолжить проверку в INPUT». Так наши блокировки чекера не касаются, но и чужие правила
    // администратора мы не обходим.
    for ip in &plan.checkers {
        let _ = writeln!(out, "{} -A FLAGSIGHT -s {ip} -j RETURN", tool(ip));
    }
    let ports = plan
        .ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    // Нет атакованных портов — нет и блокировок: остаются только правила для чекера.
    if ports.is_empty() {
        return out;
    }
    // Блокировка по адресу: TCP на перечисленные порты (`multiport`), в комментарии — правила.
    for (ip, rules) in &plan.attackers {
        let _ = writeln!(
            out,
            "{} -A FLAGSIGHT -s {ip} -p tcp -m multiport --dports {ports} -j DROP  # {}",
            tool(ip),
            rules.iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    // Блокировка по содержимому — от любого адреса: `-m string` ищет подстроку в каждом пакете
    // (алгоритм Бойера — Мура, `--icase` — без учёта регистра). Эти правила стоят после RETURN для
    // чекера. Ограничения: поиск идёт по сырым байтам отдельного пакета — URL-кодированная или
    // разбитая на два пакета нагрузка не найдётся, а совпадение в обычном запросе заблокирует
    // законного пользователя.
    for (rule, signature) in &plan.signatures {
        for tool in ["iptables", "ip6tables"] {
            let _ = writeln!(
                out,
                "{tool} -A FLAGSIGHT -p tcp -m multiport --dports {ports} -m string --algo bm --icase --string {} -j DROP  # {rule}",
                shell_quote(signature)
            );
        }
    }
    out
}

// Экранирование строки для sh. Сигнатура приходит из rules.yaml и подставляется в скрипт, который
// запустят с правами root: без экранирования строка вида `x; rm -rf /` стала бы командой.
//
// Внутри одинарных кавычек оболочка не интерпретирует ничего — ни `$`, ни обратную косую, ни
// пробелы. Единственный символ, который нельзя записать внутри, — сама одинарная кавычка. Её
// заменяют на `'\''`: закрыть кавычки, записать экранированную кавычку, открыть снова. В исходном
// коде Rust это `"'\\''"` — обратная косая удвоена уже по правилам Rust.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BanPlan {
        let mut plan = BanPlan::default();
        plan.checkers.insert("10.10.10.1".parse().unwrap());
        plan.attackers
            .entry("10.60.5.2".parse().unwrap())
            .or_default()
            .insert("sqli".to_string());
        plan.ports.insert(8080);
        plan.signatures
            .insert("sqli".to_string(), "union select".to_string());
        plan
    }

    // Порядок правил проверяется по позициям подстрок в тексте скрипта: accept для чекера обязан
    // стоять раньше drop.
    #[test]
    fn nft_allows_checker_before_dropping() {
        let script = nftables(&sample());
        let accept = script.find("@checker4 accept").unwrap();
        let drop = script.find("@attackers4 tcp dport { 8080 } drop").unwrap();
        assert!(accept < drop);
        assert!(script.contains("elements = { 10.60.5.2 }"));
        assert!(!script.contains("elements = {  }"));
    }

    #[test]
    fn iptables_quotes_signatures() {
        let script = iptables(&sample());
        assert!(script.contains("-s 10.10.10.1 -j RETURN"));
        assert!(script.contains("--string 'union select' -j DROP"));
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }
}
