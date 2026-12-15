//! Крейт `flagsight-chain`: восстановление цепочек атак (этап 3).
//!
//! Задача: по соединениям, собранным из дампа, ответить на вопрос «что делал клиент, прежде чем
//! получил чужой флаг». Алгоритм — четыре шага, по модулю на шаг:
//!
//!  &[Flow] ──collect_events──► Vec<Event>      event.rs:  соединения → события (HTTP-обмен
//!                                                          или сырой поток), по времени
//!          ──group_actors────► Vec<Actor>      actors.rs: события → действующие лица
//!                                                          (union-find: IP / токен / отпечаток),
//!                                                          у каждого — сессии
//!          ──find_dependencies► Vec<Dependency> deps.rs:  внутри сессии: какое значение из
//!                                                          какого ответа использовано в запросе
//!          ──attack_chains───► Vec<ChainReport> report.rs: сессии с утечкой флага → отчёт
//!
//! Владение. События не копируют данные соединений: `Event<'a>` держит ссылку `&'a Flow` и срезы
//! его потоков. Весь вектор `Vec<Flow>` обязан жить, пока идёт анализ; итоговый отчёт
//! (`ChainReport`) ссылок уже не содержит — в нём только владеющие строки, его можно вернуть и
//! сериализовать.

pub mod actors;
pub mod deps;
pub mod event;
pub mod report;

pub use actors::{Actor, ChainConfig, Session, group_actors};
pub use deps::{Dependency, Produced, find_dependencies};
pub use event::{Event, EventBody, collect_events};
pub use report::{ChainReport, StepReport, attack_chains};
