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
    Live(LiveArgs),
    Interfaces,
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
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub table: TableArgs,
}
