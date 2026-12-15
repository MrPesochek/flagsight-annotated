//! Команда `chain` (этап 3): восстановить и напечатать цепочки атак.
//!
//!  flagsight chain game.pcap -b checker.json          кратко: шаги и зависимости
//!  flagsight chain game.pcap -b checker.json --full   с текстами запросов и ответов
//!  flagsight chain game.pcap -b checker.json --json   то же в JSON
//!
//! Вся логика — в крейте flagsight-chain; здесь только чтение входа, вызов и печать. Функция
//! `print_chain` используется и командой `analyze --chains`.

use std::time::Duration;

use flagsight_chain::{ChainConfig, ChainReport, attack_chains};
use regex::bytes::Regex;

use crate::analysis;
use crate::cli::ChainArgs;
use crate::pipeline;

pub fn run(args: ChainArgs) -> anyhow::Result<()> {
    let engine = analysis::load_engine(&args.rules)?;
    let flag = Regex::new(&engine.rules().flag_regex)?;
    let baseline = analysis::load_baseline(&args.rules)?;
    // Без эталона команда работает, но чекер будет выглядеть как самый активный «атакующий»: он
    // читает флаги каждый раунд.
    if baseline.is_none() {
        eprintln!("warning: no --baseline, checker traffic will show up as attacks");
    }
    let (flows, _) = pipeline::collect_flows(&args.pcap, &args.table)?;
    // Настройки: пауза из командной строки, остальное по умолчанию.
    let config = ChainConfig {
        idle_gap: Duration::from_secs(args.idle_gap),
        ..ChainConfig::default()
    };
    let chains = attack_chains(&flows, &flag, baseline.as_ref(), &config, args.max_body);

    // `ChainReport` реализует Serialize — вектор цепочек печатается одним вызовом. Ранний `return`:
    // текстовый вывод ниже в этом режиме не нужен.
    if args.json {
        println!("{}", serde_json::to_string_pretty(&chains)?);
        return Ok(());
    }
    if chains.is_empty() {
        println!("no flag leaks to non-checker clients");
    }
    for (n, chain) in chains.iter().enumerate() {
        print_chain(n + 1, chain, args.full);
    }
    Ok(())
}

// Печать одной цепочки. Формат строки шага: `[номер] время  flow N#M  заголовок   FLAG ...`, под
// ней — зависимости: какое значение, из какого шага, откуда взято и куда подставлено.
pub fn print_chain(n: usize, chain: &ChainReport, full: bool) {
    println!(
        "=== chain {n}: {}  {} step(s), {} flag(s) leaked",
        chain.ips.join(", "),
        chain.steps.len(),
        chain.leaked_flags.len()
    );
    for step in &chain.steps {
        // Номер обмена внутри соединения; у сырого потока его нет — пустая строка.
        let at = step.exchange.map(|i| format!("#{i}")).unwrap_or_default();
        let flags = if step.flags.is_empty() {
            String::new()
        } else {
            format!("   FLAG {}", step.flags.join(", "))
        };
        println!(
            " [{}] {}  flow {}{at}  {}{flags}",
            step.step, step.time, step.flow_id, step.title
        );
        for dep in &step.uses {
            println!(
                // Значение печатается через `{:?}` — в кавычках и с экранированием: оно пришло из
                // трафика.
                "       uses {:?} from [{}] ({}) in {}",
                dep.value, dep.from_step, dep.source, dep.used_in
            );
        }
        if full {
            print_block(">", &step.request);
            print_block("<", &step.response);
        }
    }
    println!();
}

// Многострочный текст с отступом и маркером направления: `>` — запрос, `<` — ответ.
fn print_block(marker: &str, text: &str) {
    for line in text.lines() {
        println!("       {marker} {line}");
    }
}
