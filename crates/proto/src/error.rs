//! Единый тип ошибки для всех парсеров крейта.
//!
//! Почему enum, а не строка: вызывающий код может РАЗЛИЧАТЬ причины. Например, конвейер
//! приложения считает `Unsupported` (ARP, неизвестный протокол) нормальным пропуском, а
//! `Truncated`/`Malformed` — битым пакетом. Со строкой так не получится. Варианты ошибки — часть
//! публичного контракта библиотеки (лонгрид 07 «Ошибка как публичный контракт»).

// `thiserror::Error` — derive-макрос: по атрибутам `#[error("...")]` он генерирует `impl Display`
// (текст сообщения) и `impl std::error::Error`. Руками это три десятка строк шаблонного кода
// (лекция 5, слайд «thiserror для библиотек»).
//
// Остальные derive: Debug — для `{:?}` и тестов; Clone, PartialEq, Eq — ошибка состоит из простых
// полей, её можно копировать и сравнивать (`assert_eq!` в тестах).
//
// Поля имеют тип `&'static str`, а не String: это строковые литералы вроде "tcp", зашитые в
// бинарник. Создание ошибки не требует аллокации — важно, когда битых пакетов много.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    // Пакет обрезан: уровню `layer` нужно минимум `need` байт, а в буфере только `got`. В
    // фигурных скобках — имена полей варианта, thiserror подставит их значения.
    #[error("{layer}: need {need} bytes, got {got}")]
    Truncated {
        layer: &'static str,
        need: usize,
        got: usize,
    },
    // Формат корректный, но мы его не разбираем (не IP, неизвестная версия). `{value:#x}`
    // печатает число в шестнадцатеричном виде с префиксом 0x.
    #[error("{layer}: unsupported value {value:#x}")]
    Unsupported { layer: &'static str, value: u32 },
    // Байтов хватает, но содержимое противоречит протоколу (например, длина заголовка TCP меньше
    // минимальной).
    #[error("{layer}: malformed ({reason})")]
    Malformed {
        layer: &'static str,
        reason: &'static str,
    },
}

impl ParseError {
    // Короткий конструктор, чтобы в парсерах писать `ParseError::malformed("tcp", "...")` вместо
    // литерала структуры на три строки.
    pub fn malformed(layer: &'static str, reason: &'static str) -> Self {
        Self::Malformed { layer, reason }
    }
}
