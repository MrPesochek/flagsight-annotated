//! Описание интерфейса командной строки с помощью derive-макросов clap.
//!
//! CLI описан декларативно — обычными структурами и перечислением. Процедурные макросы
//! (`#[derive(Parser)]` и другие) генерируют по ним код разбора argv, проверку типов, справку
//! `--help` и сообщения об ошибках (лекция 12, процедурные макросы). Типы полей и есть схема:
//! `u16` для порта означает, что `--port 99999` будет отвергнут ещё до запуска нашей логики.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

// Корневая структура: глобальных опций нет, только подкоманда.
#[derive(Debug, Parser)]
#[command(
    name = "flagsight",
    version,
    about = "Traffic analyzer for Attack-Defense CTF"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

// Подкоманды — перечисление. Вариант с данными несёт структуру своих аргументов, вариант без
// данных (Interfaces) аргументов не имеет. Имя команды получается из имени варианта: Flows ->
// `flows`.
#[derive(Debug, Subcommand)]
pub enum Command {
    Flows(FlowsArgs),
    Show(ShowArgs),
    Packets(PacketsArgs),
    // Этап 2: `analyze` — анализ дампа детекторами, `inspect` — признаки одного соединения.
    Analyze(AnalyzeArgs),
    Inspect(InspectArgs),
    Live(LiveArgs),
    Interfaces,
}

// Опции правил — общие для `analyze`, `inspect` и `live`; подключаются через `flatten`, как
// TableArgs. Комментарии у полей намеренно обычные (`//`), а не документирующие (`///`): clap
// превращает doc-комментарии в текст `--help`, и справка программы изменилась бы.
#[derive(Debug, Args)]
pub struct RulesArgs {
    // Путь к файлу правил; по умолчанию `rules.yaml` в текущем каталоге. Если файла нет, программа
    // предупреждает и работает на встроенных детекторах.
    #[arg(
        long,
        short = 'r',
        default_value = "rules.yaml",
        help = "Rules file, reloaded on change in live mode"
    )]
    pub rules: PathBuf,
    // Формат флага из командной строки важнее записанного в файле: у разных соревнований он разный,
    // и менять его ради одного запуска в файле неудобно.
    #[arg(long, help = "Override flag_regex from the rules file")]
    pub flag_regex: Option<String>,
}

// Аргументы `analyze`.
#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    pub pcap: PathBuf,
    #[arg(long, help = "Write a JSON report to this file")]
    pub report: Option<PathBuf>,
    // `value_enum` — значение опции разбирается как вариант перечисления: clap сам проверит ввод и
    // перечислит допустимые значения в справке. По умолчанию Low: подсказки уровня Info скрыты.
    #[arg(long, value_enum, default_value_t = MinSeverity::Low)]
    pub min_severity: MinSeverity,
    // None — «выбрать автоматически» (см. analysis::worker_count).
    #[arg(long, help = "Analysis threads (default: number of CPUs, max 8)")]
    pub workers: Option<usize>,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}

// Аргументы `inspect`: файл, номер соединения и, если нужно, номер HTTP-обмена внутри него.
#[derive(Debug, Args)]
pub struct InspectArgs {
    pub pcap: PathBuf,
    pub flow_id: u64,
    #[arg(long, help = "Only this HTTP exchange of the flow")]
    pub exchange: Option<usize>,
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}

// Копия перечисления Severity для командной строки. Свой тип нужен потому, что `ValueEnum` — трейт
// из clap, а `Severity` живёт в библиотеке detect, которая про clap знать не должна: тащить
// зависимость от разборщика аргументов в библиотеку анализа ради одного derive неправильно.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MinSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

// Перевод «тип CLI -> тип библиотеки». Реализовать `From` здесь можно: orphan rule требует, чтобы
// либо трейт, либо хотя бы один из типов был объявлен в текущем крейте, а MinSeverity — наш (лекция
// 4). match исчерпывающий: если в один из типов добавят вариант, компилятор укажет сюда.
impl From<MinSeverity> for flagsight_detect::Severity {
    fn from(value: MinSeverity) -> Self {
        match value {
            MinSeverity::Info => Self::Info,
            MinSeverity::Low => Self::Low,
            MinSeverity::Medium => Self::Medium,
            MinSeverity::High => Self::High,
            MinSeverity::Critical => Self::Critical,
        }
    }
}

// Общие настройки таблицы потоков. Вынесены в отдельную структуру и подключаются в несколько
// команд через `#[command(flatten)]` — «вставить поля как свои».
#[derive(Debug, Args)]
pub struct TableArgs {
    // `default_value_t` — значение по умолчанию, `help` — строка справки. Имя опции получается из
    // имени поля: idle_timeout -> `--idle-timeout`.
    #[arg(
        long,
        default_value_t = 60,
        help = "Seconds of silence before a flow is closed"
    )]
    pub idle_timeout: u64,
    #[arg(
        long,
        default_value_t = 16,
        help = "Max reassembled bytes per direction, MiB"
    )]
    pub max_stream_mb: usize,
}

// Поле без `#[arg(long)]` — позиционный аргумент (путь к файлу). `PathBuf` — владеющий путь: в
// отличие от String он не обязан быть корректным UTF-8, как и имена файлов в ОС.
#[derive(Debug, Args)]
pub struct FlowsArgs {
    pub pcap: PathBuf,
    // Option<T> делает опцию необязательной; `bool` превращается во флаг без значения.
    #[arg(long, help = "Only flows with this server port")]
    pub port: Option<u16>,
    #[arg(long, help = "Print JSON lines instead of a table")]
    pub json: bool,
    #[command(flatten)]
    pub table: TableArgs,
}

// Аргументы `show`: файл и номер потока — два позиционных аргумента.
#[derive(Debug, Args)]
pub struct ShowArgs {
    pub pcap: PathBuf,
    pub flow_id: u64,
    #[arg(long, help = "Print raw segments even for HTTP")]
    pub raw: bool,
    #[arg(long, default_value_t = 4096, help = "Max body bytes to print")]
    pub max_body: usize,
    #[command(flatten)]
    pub table: TableArgs,
}

// `short = 'n'` добавляет короткую форму: `-n 20`.
#[derive(Debug, Args)]
pub struct PacketsArgs {
    pub pcap: PathBuf,
    #[arg(long, short = 'n')]
    pub limit: Option<usize>,
}

// Аргументы живого захвата: интерфейс обязателен (String без Option).
#[derive(Debug, Args)]
pub struct LiveArgs {
    #[arg(long, short = 'i')]
    pub interface: String,
    #[arg(long, short = 'f', help = "BPF filter, e.g. \"tcp port 80\"")]
    pub filter: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    // Внимание: с этапа 2 в режиме `live --json` печатаются срабатывания (Alert) в формате JSON
    // Lines, а не потоки — текст справки здесь отстаёт от поведения (см. main::live и emit_alerts).
    #[arg(long, help = "Print flows as JSON lines instead of alerts")]
    pub json: bool,
    // Этап 2: отчёт при выходе, порог серьёзности, число потоков-анализаторов и опции правил — те
    // же, что у `analyze`.
    #[arg(long, help = "Write a JSON report on exit")]
    pub report: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = MinSeverity::Low)]
    pub min_severity: MinSeverity,
    #[arg(long)]
    pub workers: Option<usize>,
    #[command(flatten)]
    pub rules: RulesArgs,
    #[command(flatten)]
    pub table: TableArgs,
}
