//! Метка времени пакета.
//!
//! В pcap время хранится как «секунды с 1970 года + доля секунды». Мы сводим всё к одному числу —
//! микросекундам с начала эпохи Unix. Одно целое число легко сравнивать, вычитать и хранить;
//! float для времени не используем, чтобы не терять точность.

// Паттерн newtype: структура-кортеж с одним полем (лекция 3). В памяти это обычный u64 (нулевая
// цена), но для компилятора — отдельный тип: нельзя случайно передать «количество байт» туда, где
// ждут время.
//
// derive: Copy — значение копируется побитово, как число; PartialOrd/Ord — метки можно сравнивать
// и сортировать; Hash — использовать как ключ; Default — нулевая метка `Timestamp(0)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub u64);

impl Timestamp {
    pub fn from_parts(secs: u64, micros: u64) -> Self {
        Self(secs * 1_000_000 + micros)
    }

    // `self` по значению, а не `&self`: тип Copy и занимает 8 байт, передавать его по ссылке нет
    // смысла.
    pub fn micros(self) -> u64 {
        self.0
    }

    // `as f64` — здесь осознанная потеря точности только для вывода в JSON (секунды с дробной
    // частью). Для вычислений используется точный u64.
    pub fn secs_f64(self) -> f64 {
        self.0 as f64 / 1e6
    }

    // Сколько прошло от `earlier` до `self`. `saturating_sub` — вычитание «с насыщением»: если
    // пакеты в файле идут не по порядку и разность отрицательна, получится 0, а не паника (debug)
    // или огромное число после переполнения (release).
    pub fn since(self, earlier: Timestamp) -> std::time::Duration {
        std::time::Duration::from_micros(self.0.saturating_sub(earlier.0))
    }
}

// Реализация трейта Display даёт типу `{}` в format!/println! и метод `.to_string()` (лекция 4).
// Печатаем время суток в UTC: ЧЧ:ММ:СС.мс — дата в логе CTF-раунда не нужна.
impl std::fmt::Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secs = self.0 / 1_000_000;
        let millis = (self.0 % 1_000_000) / 1000;
        let day = secs % 86_400;
        write!(
            f,
            "{:02}:{:02}:{:02}.{millis:03}",
            day / 3600,
            day % 3600 / 60,
            day % 60
        )
    }
}

// Модуль тестов компилируется только при `cargo test` (`#[cfg(test)]` — условная компиляция).
// `use super::*` импортирует всё из родительского модуля, включая приватное.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_time_of_day_in_utc() {
        let ts = Timestamp::from_parts(1_700_000_000 + 3661, 250_000);
        assert_eq!(ts.to_string(), "23:14:21.250");
    }
}
