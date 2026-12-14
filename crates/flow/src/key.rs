//! Идентификация соединения.
//!
//! TCP- или UDP-соединение однозначно определяется «пятёркой»: протокол, IP и порт одной стороны,
//! IP и порт другой. Пакеты в обе стороны должны попадать в один и тот же поток, поэтому ключ
//! делается симметричным.

use std::fmt;
use std::net::IpAddr;

// Одна сторона соединения: адрес + порт. Набор derive выбран под использование: Copy (маленькая
// структура), Hash + Eq (входит в ключ HashMap), PartialOrd + Ord (нужно сравнение `a <= b` для
// нормализации ключа; derive сравнивает поля по порядку объявления: сначала ip, потом port).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl Endpoint {
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

// IPv6-адрес с портом принято писать в квадратных скобках — `[::1]:443`, иначе двоеточия адреса
// сливаются с двоеточием порта.
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

// Транспортный протокол потока (L4 — четвёртый уровень модели OSI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum L4 {
    Tcp,
    Udp,
}

impl fmt::Display for L4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // match — это выражение: его результат (строковый литерал) сразу передаётся в write_str.
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

// Ключ таблицы потоков. Стороны хранятся упорядоченно (`lo` <= `hi`), а не как
// «источник/получатель» — поэтому пакет A->B и ответ B->A дают одинаковый ключ и находят один и
// тот же поток за один поиск в HashMap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub l4: L4,
    pub lo: Endpoint,
    pub hi: Endpoint,
}

impl FlowKey {
    // Нормализация: меньшая сторона всегда в `lo`. if — выражение, возвращающее кортеж, который
    // тут же деструктурируется.
    pub fn new(l4: L4, a: Endpoint, b: Endpoint) -> Self {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        Self { l4, lo, hi }
    }
}

// Направление внутри потока — относительно ролей клиент/сервер, а не относительно ключа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    ToServer,
    ToClient,
}

impl Direction {
    // Направление как индекс: у потока много парных счётчиков вида `[u64; 2]` (пакеты, байты,
    // TTL...), и `packets[dir.index()]` выбирает нужную половину. Массив из двух элементов вместо
    // двух полей убирает дублирование кода «для клиента» и «для сервера».
    pub fn index(self) -> usize {
        match self {
            Self::ToServer => 0,
            Self::ToClient => 1,
        }
    }

    pub fn arrow(self) -> &'static str {
        match self {
            Self::ToServer => "->",
            Self::ToClient => "<-",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_the_same_for_both_directions() {
        let a = Endpoint::new("10.0.0.1".parse().unwrap(), 40000);
        let b = Endpoint::new("10.0.0.2".parse().unwrap(), 80);
        assert_eq!(FlowKey::new(L4::Tcp, a, b), FlowKey::new(L4::Tcp, b, a));
        assert_ne!(FlowKey::new(L4::Tcp, a, b), FlowKey::new(L4::Udp, a, b));
    }

    #[test]
    fn ipv6_endpoint_uses_brackets() {
        let e = Endpoint::new("::1".parse().unwrap(), 443);
        assert_eq!(e.to_string(), "[::1]:443");
    }
}
