#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub u64);

impl Timestamp {
    pub fn from_parts(secs: u64, micros: u64) -> Self {
        Self(secs * 1_000_000 + micros)
    }

    pub fn micros(self) -> u64 {
        self.0
    }

    pub fn secs_f64(self) -> f64 {
        self.0 as f64 / 1e6
    }

    pub fn since(self, earlier: Timestamp) -> std::time::Duration {
        std::time::Duration::from_micros(self.0.saturating_sub(earlier.0))
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_time_of_day_in_utc() {
        let ts = Timestamp::from_parts(1_700_000_000 + 3661, 250_000);
        assert_eq!(ts.to_string(), "23:14:21.250");
    }
}
