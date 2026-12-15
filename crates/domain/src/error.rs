use thiserror::Error;

/// Errors raised when raw data breaks a domain rule.
// Ошибка домена — обычный enum (неделя 3). `Error` из thiserror генерирует `impl Display` по
// атрибутам `#[error(...)]` и `impl std::error::Error`. PartialEq нужен, чтобы в тестах сравнивать
// ошибки через assert_eq!.
// Ошибка — публичный контракт (лонгрид 07). `non_exhaustive` заставляет внешний код писать в match
// ветку `_`, и мы сможем добавлять новые варианты, не ломая клиентов.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DomainError {
    /// The first four bytes do not belong to any supported capture format.
    // `{0}` — первое поле варианта. `:02x?` — Debug-вывод массива в hex по два знака: `[5b, 77, 6f,
    // 72]`.
    // Вариант-кортеж с данными: сохраняем сами байты, чтобы сообщение было полезным.
    #[error("unknown capture magic {0:02x?}")]
    UnknownMagic([u8; 4]),
}
