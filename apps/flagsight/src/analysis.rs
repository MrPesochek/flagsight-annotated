use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel, sync_channel};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use flagsight_capture::PacketSource;
use flagsight_detect::{Alert, ClientTracker, Engine, RuleSet};
use flagsight_flow::{Flow, FlowConfig};
use flagsight_profile::Baseline;

use crate::cli::RulesArgs;
use crate::output::FlowSummary;
use crate::pipeline::{self, Clock, Stats};

const JOB_QUEUE: usize = 1024;
const RELOAD_CHECK: Duration = Duration::from_secs(2);

pub type SharedEngine = Arc<RwLock<Arc<Engine>>>;

pub struct FlowResult {
    pub flow: Flow,
    pub summary: FlowSummary,
    pub alerts: Vec<Alert>,
}

pub fn load_engine(args: &RulesArgs) -> anyhow::Result<Engine> {
    let mut rules = if args.rules.exists() {
        RuleSet::load(&args.rules)
            .with_context(|| format!("bad rules in {}", args.rules.display()))?
    } else {
        eprintln!(
            "warning: {} not found, using built-in defaults",
            args.rules.display()
        );
        RuleSet::empty()
    };
    if let Some(regex) = &args.flag_regex {
        rules.flag_regex = regex.clone();
    }
    let engine = Engine::new(rules)?;
    Ok(match load_baseline(args)? {
        Some(baseline) => engine.with_baseline(baseline),
        None => engine,
    })
}

pub fn load_baseline(args: &RulesArgs) -> anyhow::Result<Option<Baseline>> {
    args.baseline
        .as_deref()
        .map(|path| Baseline::load(path).with_context(|| "cannot load checker baseline"))
        .transpose()
}

pub fn worker_count(requested: Option<usize>) -> usize {
    requested
        .unwrap_or_else(|| thread::available_parallelism().map_or(2, |n| n.get()))
        .clamp(1, 8)
}

pub fn analyze(
    source: PacketSource,
    config: FlowConfig,
    clock: Clock,
    engine: &SharedEngine,
    workers: usize,
    mut on_result: impl FnMut(FlowResult) + Send,
) -> anyhow::Result<Stats> {
    let clients = Mutex::new(ClientTracker::default());
    let (job_tx, job_rx) = sync_channel::<Flow>(JOB_QUEUE);
    let job_rx = Mutex::new(job_rx);
    let (result_tx, result_rx) = channel::<FlowResult>();

    thread::scope(|scope| {
        for _ in 0..workers {
            let result_tx = result_tx.clone();
            let (job_rx, clients) = (&job_rx, &clients);
            scope.spawn(move || worker(job_rx, result_tx, engine, clients));
        }
        drop(result_tx);
        let printer = scope.spawn(move || result_rx.into_iter().for_each(&mut on_result));

        let stats = pipeline::run(source, config, clock, |flow| {
            if job_tx.send(flow).is_err() {
                eprintln!("warning: analysis workers stopped, flow dropped");
            }
        });
        drop(job_tx);
        if printer.join().is_err() {
            anyhow::bail!("output thread panicked");
        }
        stats
    })
}

fn worker(
    jobs: &Mutex<Receiver<Flow>>,
    results: Sender<FlowResult>,
    engine: &SharedEngine,
    clients: &Mutex<ClientTracker>,
) {
    let mut output_gone = false;
    loop {
        let job = jobs.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(flow) = job else {
            return;
        };
        if output_gone {
            continue;
        }
        let engine = Arc::clone(&engine.read().unwrap_or_else(PoisonError::into_inner));
        let alerts = engine.analyze(&flow, clients).alerts;
        let summary = FlowSummary::from_flow(&flow);
        output_gone = results
            .send(FlowResult {
                flow,
                summary,
                alerts,
            })
            .is_err();
    }
}

pub fn spawn_reloader(
    args: RulesArgs,
    engine: SharedEngine,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let modified = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        let mut last: Option<SystemTime> = modified(&args.rules);
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(RELOAD_CHECK);
            let current = modified(&args.rules);
            if current == last {
                continue;
            }
            last = current;
            match load_engine(&args) {
                Ok(new) => {
                    let count = new.rules().rules.len();
                    *engine.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(new);
                    eprintln!(
                        "rules reloaded: {count} rules from {}",
                        args.rules.display()
                    );
                }
                Err(e) => eprintln!("rules not reloaded, keeping the old ones: {e:#}"),
            }
        }
    })
}
