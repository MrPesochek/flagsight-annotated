use std::path::PathBuf;

use clap::{Parser, Subcommand};

// clap derive: структура описывает аргументы, `Parser` генерирует разбор, `--help` и `--version`.
// Doc-комментарии `///` у полей и вариантов clap превращает в текст справки.
#[derive(Debug, Parser)]
#[command(version, about = "Traffic analyzer for Attack-Defense CTF games")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

// Подкоманды — варианты enum. Новые команды (`packets`, `flows`, ...) будут добавляться сюда.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the format and size of capture files
    Info {
        /// Capture files to inspect
        // Хотя бы один файл обязателен: без файлов clap выдаст ошибку использования с кодом 2.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}
