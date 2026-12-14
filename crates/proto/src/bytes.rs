//! Вспомогательные функции чтения чисел из байтового буфера.
//!
//! Сетевые протоколы передают многобайтовые числа в порядке big-endian («сетевой порядок байт»:
//! старший байт идёт первым). x86 и ARM — little-endian, поэтому нельзя просто «наложить» число
//! на память: байты собирают явно через `from_be_bytes`.
//!
//! Здесь два стиля. Функции `need`/`be16`/`be32` — для заголовков фиксированного формата (IP,
//! TCP): один раз проверили длину, дальше читаем по известным смещениям. `Reader` — курсор для
//! форматов переменной длины (DNS, TLS), где каждое следующее поле начинается там, где
//! закончилось предыдущее.

use crate::ParseError;

// Проверка «в буфере есть хотя бы `len` байт». Возвращает `Result<(), _>`, поэтому её удобно
// вызывать с оператором `?`: `need(buf, 20, "tcp")?;` — при нехватке байтов функция-парсер сразу
// вернёт ошибку Truncated.
//
// `&[u8]` — срез: «толстый» указатель (адрес + длина), он одалживает данные и ничего не копирует
// (лекция 2; лонгрид 01).
pub fn need(buf: &[u8], len: usize, layer: &'static str) -> Result<(), ParseError> {
    if buf.len() < len {
        return Err(ParseError::Truncated {
            layer,
            need: len,
            got: buf.len(),
        });
    }
    Ok(())
}

// Читает u16 в big-endian по смещению `at`. Индексация `buf[at]` в Rust проверяет границы и
// паникует при выходе за них, поэтому контракт такой: вызывающий сначала делает `need(...)`.
// Паника тут — защита от ошибки программиста, а не способ обработки плохого пакета.
pub fn be16(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

pub fn be32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

// Курсор по буферу. Хранит срез и текущую позицию.
//
// `<'a>` — параметр времени жизни: Reader не владеет байтами, он одолжил их у кого-то на время
// `'a` и не может пережить исходный буфер (лекция 8, структуры со ссылками).
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    layer: &'static str,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8], layer: &'static str) -> Self {
        Self { buf, pos: 0, layer }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    // Ключевой метод: отдаёт следующие `len` байт и сдвигает позицию.
    //
    // Обратите внимание на сигнатуру: `&mut self`, но результат — `&'a [u8]`, а не срез с
    // временем жизни `&mut self`. То есть возвращённый кусок привязан к ИСХОДНОМУ буферу, а не к
    // Reader. Поэтому можно взять кусок, продолжить читать дальше (снова `&mut self`) и при этом
    // держать первый кусок — borrow checker не возражает. Если бы было написано `-> &[u8]`
    // (elision привязал бы результат к self), второй вызов take был бы запрещён, пока жив первый
    // срез.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        need(&self.buf[self.pos..], len, self.layer)?;
        let out = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    // `self.take(1)?` — если байтов нет, `?` вернёт ошибку из функции; иначе получаем срез длины
    // 1 и берём его единственный элемент.
    pub fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, ParseError> {
        Ok(be16(self.take(2)?, 0))
    }

    // 3-байтовое число (встречается в TLS: длина handshake-сообщения). `u32::from(b[0])` —
    // расширение u8 -> u32 без потерь через трейт From (а не `as`), затем сдвигами ставим байты
    // на места. Приоритет в Rust: `<<` выше, чем `|`, поэтому скобки не нужны.
    pub fn u24(&mut self) -> Result<u32, ParseError> {
        let b = self.take(3)?;
        Ok(u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]))
    }

    pub fn u32(&mut self) -> Result<u32, ParseError> {
        Ok(be32(self.take(4)?, 0))
    }

    // Пропустить `len` байт. `.map(|_| ())` выбрасывает срез и оставляет `Result<(), _>`.
    pub fn skip(&mut self, len: usize) -> Result<(), ParseError> {
        self.take(len).map(|_| ())
    }
}
