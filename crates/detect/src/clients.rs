//! Поведенческая статистика по клиентам: сколько соединений и запросов сделал IP-адрес, сколько
//! разных путей обошёл, какая доля ответов — ошибки, с какой частотой он ходит.
//!
//! Зачем это в A/D. Отдельный запрос сканера (`GET /admin` -> 404) ничем не примечателен;
//! подозрительна совокупность: десятки разных путей и почти все с ошибками. Проверяющая система
//! (чекер), наоборот, ходит по одним и тем же путям и получает 200. Чтобы это увидеть, нужна память
//! между соединениями — единственное изменяемое состояние, которое переживает один Flow.
//!
//! Сам `ClientTracker` — обычная структура с методами `&mut self`: про потоки ОС он ничего не
//! знает. Общий доступ из нескольких потоков-анализаторов обеспечивает тот, кто им владеет: он
//! кладёт трекер в `Mutex` (см. engine.rs и apps/flagsight/src/analysis.rs).

use std::collections::{HashMap, HashSet};

use flagsight_proto::Timestamp;

// Предел числа разных путей, которые запоминаются для одного клиента. Без него память трекера
// росла бы без ограничений: сканер (или атакующий нарочно) может запрашивать миллионы уникальных
// путей, и каждая строка осталась бы в множестве навсегда. Для признака `client.distinct_paths`
// точное значение после нескольких тысяч уже не важно — пороги правил на порядки ниже.
const MAX_PATHS: usize = 4096;

// Накопленные данные об одном клиенте. Приватная структура — наружу отдаётся только снимок
// (ClientSnapshot).
#[derive(Debug, Clone, Default)]
struct ClientStats {
    flows: u64,
    requests: u64,
    errors: u64,
    // Множество уже встреченных путей: нужен только ответ на вопрос «видели или нет» и размер,
    // порядок не важен — поэтому HashSet. Строки собственные (String): статистика живёт дольше, чем
    // Flow, из которого путь взят.
    paths: HashSet<String>,
    // Время первой активности: Option, потому что до первого события его нет.
    first: Option<Timestamp>,
    last: Timestamp,
}

// Снимок статистики на момент запроса. Маленькая структура из чисел, поэтому Copy: её можно вернуть
// из-под блокировки и передавать по значению, не держа ссылок на внутренности трекера.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ClientSnapshot {
    pub flows: u64,
    pub requests: u64,
    pub distinct_paths: usize,
    pub error_ratio: f64,
    pub rate_per_min: f64,
}

// Ключ — IP-адрес клиента строкой (без порта: порт у каждого соединения свой).
#[derive(Debug, Default)]
pub struct ClientTracker {
    clients: HashMap<String, ClientStats>,
}

impl ClientTracker {
    // Учесть новое соединение. `entry(..).or_default()` — «найти запись или создать пустую» за одно
    // обращение к таблице (Entry API).
    pub fn record_flow(&mut self, client: &str, ts: Timestamp) {
        let stats = self.clients.entry(client.to_string()).or_default();
        stats.flows += 1;
        // `get_or_insert` записывает значение, только если там None: первое время не
        // перезаписывается.
        stats.first.get_or_insert(ts);
        stats.last = stats.last.max(ts);
    }

    // Учесть HTTP-запрос и сразу вернуть свежий снимок — он и попадёт в признаки именно этого
    // запроса.
    pub fn record_request(
        &mut self,
        client: &str,
        ts: Timestamp,
        path: &str,
        status: Option<u16>,
    ) -> ClientSnapshot {
        let stats = self.clients.entry(client.to_string()).or_default();
        stats.requests += 1;
        // Ошибкой считается ответ с кодом 400 и выше. Запрос без ответа (None) ошибкой не
        // считается.
        if status.is_some_and(|s| s >= 400) {
            stats.errors += 1;
        }
        // Сначала проверка по `&str`, и только для нового пути — выделение String. Простое
        // `insert(path.to_string())` выделяло бы память на каждый запрос, даже повторный. Условие
        // на размер стоит первым: по достижении MAX_PATHS новые пути не запоминаются (`&&`
        // вычисляется лениво, поиск в множестве тогда даже не выполняется), и счётчик разных путей
        // останавливается на пределе.
        if stats.paths.len() < MAX_PATHS && !stats.paths.contains(path) {
            stats.paths.insert(path.to_string());
        }
        stats.first.get_or_insert(ts);
        stats.last = stats.last.max(ts);
        snapshot(stats)
    }

    // Снимок без изменения состояния (для не-HTTP потоков). Неизвестный клиент — снимок из нулей
    // (`unwrap_or_default`).
    pub fn snapshot(&self, client: &str) -> ClientSnapshot {
        self.clients.get(client).map(snapshot).unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.clients.len()
    }

    // Clippy требует `is_empty` у типа с публичным `len` — общепринятое соглашение.
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }
}

// Свободная функция: вычисляет производные величины из накопленных счётчиков.
fn snapshot(stats: &ClientStats) -> ClientSnapshot {
    let span_min = stats
        .first
        // Интервал наблюдения в минутах, но не меньше одной: иначе клиент, сделавший 3 запроса за
        // 10 мс, получил бы «18 000 запросов в минуту».
        .map_or(0.0, |first| stats.last.since(first).as_secs_f64() / 60.0)
        .max(1.0);
    ClientSnapshot {
        flows: stats.flows,
        requests: stats.requests,
        distinct_paths: stats.paths.len(),
        // Защита от деления на ноль: у f64 оно дало бы NaN, а NaN ломает сравнения в правилах.
        error_ratio: if stats.requests == 0 {
            0.0
        } else {
            stats.errors as f64 / stats.requests as f64
        },
        rate_per_min: stats.requests as f64 / span_min,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_paths_errors_and_rate() {
        let mut t = ClientTracker::default();
        t.record_request("a", Timestamp(0), "/x", Some(200));
        t.record_request("a", Timestamp(30_000_000), "/x", Some(404));
        let s = t.record_request("a", Timestamp(120_000_000), "/y", Some(500));
        assert_eq!(s.requests, 3);
        assert_eq!(s.distinct_paths, 2);
        assert!((s.error_ratio - 2.0 / 3.0).abs() < 1e-9);
        assert!((s.rate_per_min - 1.5).abs() < 1e-9);
        assert_eq!(t.snapshot("b"), ClientSnapshot::default());
    }
}
