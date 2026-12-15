//! Command line entry point of flagsight.

// Модуль `cli` — приватный, в бинарнике `pub(crate)` даже не нужен: снаружи его никто не видит.
mod cli;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::Parser;
use flagsight_application::inspect_capture;
use flagsight_infrastructure::FsCaptures;

use crate::cli::{Cli, Command};

// main возвращает ExitCode: так программа сама выставляет код завершения без `process::exit`.
fn main() -> ExitCode {
    let cli = Cli::parse();
    // match по подкоманде. Компилятор проверяет, что разобраны все варианты.
    match cli.command {
        Command::Info { files } => info(&files),
    }
}

// Ошибка в одном файле не останавливает обработку остальных (лонгрид 08 про накопление ошибок):
// печатаем её и запоминаем, что был сбой. В конце — код 1, если хоть что-то не удалось.
fn info(files: &[PathBuf]) -> ExitCode {
    let mut failed = false;
    for path in files {
        match inspect_one(path) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                // `{:#}` у anyhow печатает всю цепочку причин через двоеточие: контекст → ошибка
                // сценария → ошибка ОС.
                eprintln!("error: {err:#}");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

// `&Path` вместо `&PathBuf` — как `&str` вместо `&String`: принимаем самый общий заимствованный тип
// (clippy подсказывает это правилом ptr_arg).
fn inspect_one(path: &Path) -> anyhow::Result<String> {
    let info = inspect_capture(&FsCaptures, path)
        // Контекст от anyhow: библиотека знает техническую причину, а приложение знает, какой файл
        // просил пользователь. Замыкание вызывается только при ошибке — на успешном пути format! не
        // тратится.
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    Ok(format!(
        "{}: {}, {} bytes",
        path.display(),
        info.format,
        info.size
    ))
}
