//! Ошибки захвата и чтения файлов.

// В отличие от ParseError этот тип не Clone и не PartialEq: внутри лежит std::io::Error, который
// не умеет ни того, ни другого.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    // `#[from]` генерирует `impl From<std::io::Error> for CaptureError`. Благодаря этому в
    // функциях, возвращающих `Result<_, CaptureError>`, можно писать `reader.read_exact(&mut
    // buf)?` — `?` сам завернёт io::Error в вариант Io. Заодно исходная ошибка сохраняется как
    // `source()` — цепочка причин (лекция 5, слайд «thiserror: from, source»).
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    // Первые байты файла не похожи ни на pcap, ни на pcapng.
    #[error("not a pcap or pcapng file")]
    UnknownFormat,
    #[error("unsupported link type {0}")]
    UnsupportedLinkType(u32),
    // Файл повреждён; `&'static str` — фиксированное описание без аллокации.
    #[error("corrupted capture: {0}")]
    Corrupted(&'static str),
    // Вариант существует только при включённой feature `live`: без неё типа pcap::Error в
    // программе нет вообще. `#[cfg]` можно ставить не только на модули и функции, но и на
    // отдельные варианты enum.
    #[cfg(feature = "live")]
    #[error("live capture: {0}")]
    Live(#[from] pcap::Error),
}
