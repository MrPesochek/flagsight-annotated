//! Накопление результатов анализа и запись JSON-отчёта (этап 2).
//!
//! `Collector` собирает краткие сводки соединений и срабатывания по мере их появления; в конце из
//! него строятся итоговая сводка на экране и файл отчёта. С этапа 3 он по запросу (`analyze
//! --chains`) сохраняет и сами соединения — для восстановления цепочек атак, а в отчёте появился
//! раздел `chains`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use flagsight_chain::ChainReport;
use flagsight_detect::{Alert, Severity};
use flagsight_flow::Flow;
use serde::Serialize;

use crate::analysis::FlowResult;
use crate::output::FlowSummary;
use crate::pipeline::Stats;

// Поля публичные: main читает их напрямую (например, число соединений).
#[derive(Debug, Default)]
pub struct Collector {
    pub flows: Vec<FlowSummary>,
    pub alerts: Vec<Alert>,
    // Этап 3: сохранять ли сами соединения (нужно для `analyze --chains`) и где они лежат.
    pub keep_flows: bool,
    pub raw_flows: Vec<Flow>,
}

impl Collector {
    // Конструктор «с сохранением соединений»: одно поле задано, остальные — из `Default` (struct
    // update syntax).
    pub fn keeping_flows() -> Self {
        Self {
            keep_flows: true,
            ..Self::default()
        }
    }

    // Принять результат по значению: сводка перемещается в вектор, срабатывания — тоже (`extend` из
    // вектора забирает элементы без копирования). Сам Flow с мегабайтами данных обычно здесь
    // уничтожается — в памяти остаётся только краткое. Исключение — режим `keep_flows` (этап 3):
    // тогда Flow перемещается в `raw_flows`. `result` разбирается по полям: каждое поле уходит
    // своему владельцу (частичное перемещение).
    pub fn add(&mut self, result: FlowResult) {
        self.flows.push(result.summary);
        self.alerts.extend(result.alerts);
        if self.keep_flows {
            self.raw_flows.push(result.flow);
        }
    }

    // Результаты приходят от нескольких потоков в произвольном порядке, поэтому перед выводом и
    // записью наводим порядок: соединения по номеру, срабатывания по времени (у f64 нет `Ord` —
    // `total_cmp`), при равном времени — по номеру соединения.
    pub fn sort(&mut self) {
        self.flows.sort_by_key(|f| f.id);
        self.raw_flows.sort_by_key(|f| f.id);
        self.alerts
            .sort_by(|a, b| a.ts.total_cmp(&b.ts).then(a.flow_id.cmp(&b.flow_id)));
    }

    // Счётчик срабатываний по правилам. BTreeMap — чтобы вывод шёл по алфавиту и не менялся от
    // запуска к запуску. Ключи — `&str`, заимствованные у самих срабатываний: строки не копируются.
    pub fn by_rule(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for alert in &self.alerts {
            // Entry API: найти счётчик или вставить ноль, получить `&mut` и увеличить — одно
            // обращение к словарю.
            *counts.entry(alert.rule.as_str()).or_insert(0) += 1;
        }
        counts
    }

    // Утечки флагов: Critical на этапе 2 выдаёт только детектор flag-leak (и правила, если в файле
    // кто-то назначит им `critical`).
    pub fn leaks(&self) -> impl Iterator<Item = &Alert> {
        self.alerts
            .iter()
            .filter(|a| a.severity == Severity::Critical)
    }
}

// Форма JSON-отчёта. Структура ничем не владеет — только ссылки на уже собранные данные (время
// жизни `'a`): чтобы записать отчёт, ничего не копируется. serde умеет сериализовать и ссылки, и
// срезы.
#[derive(Serialize)]
struct Report<'a> {
    tool: &'static str,
    version: &'static str,
    stats: &'a Stats,
    alerts_by_rule: BTreeMap<&'a str, usize>,
    alerts: &'a [Alert],
    // Этап 3: цепочки атак (пустой массив, если их не строили).
    chains: &'a [ChainReport],
    flows: &'a [FlowSummary],
}

// Запись отчёта в файл.
pub fn write(
    path: &Path,
    stats: &Stats,
    collector: &Collector,
    chains: &[ChainReport],
) -> anyhow::Result<()> {
    let report = Report {
        tool: "flagsight",
        // Версия пакета из Cargo.toml подставляется на этапе компиляции.
        version: env!("CARGO_PKG_VERSION"),
        stats,
        alerts_by_rule: collector.by_rule(),
        alerts: &collector.alerts,
        chains,
        flows: &collector.flows,
    };
    // BufWriter копит мелкие записи сериализатора и отдаёт их ОС крупными кусками.
    // `to_writer_pretty` пишет JSON прямо в файл, не собирая всю строку в памяти. Оба `?`
    // превращают io::Error и serde_json::Error в anyhow::Error.
    let file = BufWriter::new(File::create(path)?);
    serde_json::to_writer_pretty(file, &report)?;
    Ok(())
}
