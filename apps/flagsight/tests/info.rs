//! Интеграционные тесты: каталог tests/ — отдельные крейты, которые видят программу только снаружи.
//! `env!("CARGO_BIN_EXE_flagsight")` — путь к собранному бинарнику, его подставляет cargo.
//! Запускаем настоящий процесс и проверяем вывод и код завершения.

//! End-to-end tests of the `info` command.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Output};

// Вспомогательные функции возвращают Result, а не делают unwrap: правило clippy `unwrap_used`
// разрешает unwrap только внутри самих #[test]-функций.
fn temp_file(name: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let path = std::env::temp_dir().join(format!("flagsight-cli-{}-{name}", std::process::id()));
    fs::write(&path, bytes)?;
    Ok(path)
}

fn flagsight(args: &[&OsStr]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_flagsight"))
        .args(args)
        .output()
}

#[test]
fn info_prints_format_and_size() {
    let path = temp_file("ok.pcap", &[0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00]).unwrap();
    let out = flagsight(&["info".as_ref(), path.as_os_str()]).unwrap();
    fs::remove_file(&path).unwrap();

    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("pcap (little-endian, microseconds), 8 bytes"),
        "{stdout}"
    );
}

#[test]
fn info_reports_every_bad_file_and_fails() {
    let good = temp_file("good.pcapng", &[0x0a, 0x0d, 0x0d, 0x0a]).unwrap();
    let bad = temp_file("bad.txt", b"hello").unwrap();
    let missing = PathBuf::from("/no/such/dump.pcap");
    let out = flagsight(&[
        "info".as_ref(),
        bad.as_os_str(),
        good.as_os_str(),
        missing.as_os_str(),
    ])
    .unwrap();
    fs::remove_file(&good).unwrap();
    fs::remove_file(&bad).unwrap();

    assert!(!out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stdout.contains("pcapng, 4 bytes"), "{stdout}");
    assert!(stderr.contains("unknown capture magic"), "{stderr}");
    assert!(
        stderr.contains("cannot open /no/such/dump.pcap"),
        "{stderr}"
    );
}

// Код 2 — стандартный код clap для неправильных аргументов.
#[test]
fn info_without_files_is_a_usage_error() {
    let out = flagsight(&["info".as_ref()]).unwrap();
    assert_eq!(out.status.code(), Some(2));
}
