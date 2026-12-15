//! Команда `learn` (этап 3): собрать эталон чекера по началу дампа и записать его в JSON.
//!
//!  flagsight learn game.pcap --until 120 -o checker.json
//!
//! Идея: в начале игры сеть между командами закрыта, к сервису ходит только чекер. Всё, что за это
//! время клало флаги в сервис, — чекер; его отпечатки и есть эталон. Дальше файл передают остальным
//! командам опцией `--baseline`.

use anyhow::bail;
use flagsight_profile::Learner;
use flagsight_proto::Timestamp;
use regex::bytes::Regex;

use crate::analysis;
use crate::cli::LearnArgs;
use crate::pipeline;

pub fn run(args: LearnArgs) -> anyhow::Result<()> {
    // Движок здесь нужен только ради шаблона флага из rules.yaml (с учётом `--flag-regex`).
    let engine = analysis::load_engine(&args.rules)?;
    let flag = Regex::new(&engine.rules().flag_regex)?;
    let (flows, _) = pipeline::collect_flows(&args.pcap, &args.table)?;
    // Начало захвата — самое раннее начало соединения. `min()` возвращает None для пустого набора;
    // `let ... else` превращает это в понятную ошибку. `bail!` — макрос anyhow: «вернуть Err с
    // таким текстом».
    let Some(start) = flows.iter().map(|f| f.first_seen).min() else {
        bail!("{} has no flows", args.pcap.display());
    };
    // Граница окна обучения: начало + N секунд. Timestamp хранит микросекунды в u64.
    // `saturating_mul`/`saturating_add` — арифметика с насыщением: при переполнении получается
    // максимальное значение, а не паника и не «заворачивание». Число секунд вводит пользователь, и
    // огромное значение должно означать «до конца файла», а не аварию.
    let until = args
        .until
        .map(|secs| Timestamp(start.0.saturating_add(secs.saturating_mul(1_000_000))));

    let learner = Learner::new(flag, until, args.checker_ips.iter().copied());
    let mut baseline = learner.learn(&flows);
    baseline.threshold = args.threshold;
    // Пустой эталон бесполезен и опасен (никто не будет считаться чекером), поэтому это ошибка с
    // подсказкой, а не пустой файл.
    if baseline.is_empty() {
        bail!(
            "no checker traffic found: no client sent a flag in the learning window; pass --checker-ip"
        );
    }

    // Служебные сообщения — в stderr, профили — в stdout.
    eprintln!("checker addresses: {:?}", baseline.checker_ips());
    for profile in &baseline.profiles {
        println!(
            "profile {}  flows={}  ports={:?}\n    {}",
            profile.id, profile.flows, profile.ports, profile.fingerprint
        );
    }
    // `?` превращает BaselineError в anyhow::Error; путь и причина уже внутри ошибки.
    baseline.save(&args.output)?;
    eprintln!(
        "baseline with {} profiles written to {}",
        baseline.profiles.len(),
        args.output.display()
    );
    Ok(())
}
