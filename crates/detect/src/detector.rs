//! Общий интерфейс детекторов (`trait Detector`) и результат их работы (`Alert`).
//!
//! Детектор — «один способ заметить подозрительное». На этапе 2 их три: утечка флага, правила из
//! YAML и встроенные подсказки. Дальше появятся новые, а движку (Engine) должно быть всё равно,
//! сколько их и как они устроены, — ему достаточно уметь вызвать `inspect`. Такой набор разнотипных
//! объектов с общим поведением хранится как `Vec<Box<dyn Detector>>` (лекция 9: trait objects,
//! динамическая диспетчеризация; лекция 4: трейты).

use flagsight_flow::Flow;
use serde::Serialize;

use crate::features::{Subject, SubjectKind};
use crate::rules::Severity;

// Срабатывание детектора. Структура полностью владеет своими данными (String, без времён жизни):
// она переживает и Flow, и признаки — её пересылают через канал в поток вывода, копят в отчёте,
// сериализуют в JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Alert {
    pub flow_id: u64,
    pub subject: SubjectKind,
    // Время в секундах с 1970 года дробным числом — так удобнее в JSON, чем микросекунды в u64.
    pub ts: f64,
    pub client: String,
    pub server: String,
    // Имя детектора — литерал из кода; имя правила — String, потому что приходит из файла.
    pub detector: &'static str,
    pub rule: String,
    pub severity: Severity,
    // Рекомендация заблокировать клиента. На этапе 2 это только пометка в отчёте.
    pub ban: bool,
    pub message: String,
}

impl Alert {
    // Конструктор заполняет то, что известно из контекста (поток, объект анализа, детектор,
    // правило), и ставит умолчания для остального. `rule: impl Into<String>` принимает и `&str`, и
    // `String` без лишней копии.
    pub fn new(
        flow: &Flow,
        subject: &Subject<'_>,
        detector: &'static str,
        rule: impl Into<String>,
    ) -> Self {
        Self {
            flow_id: flow.id,
            subject: subject.kind,
            ts: subject.ts.secs_f64(),
            client: flow.client.to_string(),
            server: flow.server.to_string(),
            detector,
            rule: rule.into(),
            severity: Severity::Info,
            ban: false,
            message: String::new(),
        }
    }

    // Методы-«строители» (builder): принимают `self` ПО ЗНАЧЕНИЮ, меняют поле и возвращают `self`.
    // Поэтому вызовы складываются в цепочку без временных переменных и без `mut` у вызывающего:
    // `Alert::new(..).severity(High).ban(true).message(..)`. Значение перемещается сквозь цепочку,
    // копий нет. (В лекции 12 паттерн Builder упоминается как «внутренний DSL без макросов».)
    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn ban(mut self, ban: bool) -> Self {
        self.ban = ban;
        self
    }

    pub fn message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }
}

// Трейт детектора.
//
// `: Send + Sync` — супертрейты: реализовать Detector можно только для типа, который безопасно
// перемещать в другой поток (Send) и на который можно ссылаться из нескольких потоков одновременно
// (Sync). Требование записано в самом трейте, поэтому `Box<dyn Detector>` автоматически Send +
// Sync, а с ним и весь Engine — его можно положить в Arc и вызывать из всех потоков-анализаторов
// (лекция 10, «Sync & Send»). Без этой строки компилятор не пустил бы Engine в `thread::scope`.
//
// Следствие для реализаций: методы принимают `&self`, изменяемого состояния у детектора быть не
// должно (или оно должно быть за Mutex/атомиком).
//
// Почему `dyn`, а не обобщения. С обобщениями (`Engine<D: Detector>`) в векторе мог бы лежать
// только один конкретный тип; для трёх разных понадобился бы кортеж или enum, и добавление
// детектора меняло бы тип Engine. `Vec<Box<dyn Detector>>` — однородный список «чего угодно,
// умеющего inspect»; новый детектор добавляется одной строкой, в том числе снаружи крейта
// (`Engine::with_detector`). Цена — косвенный вызов через таблицу виртуальных методов (vtable) и
// невозможность встраивания (inline). Здесь она ничтожна: один вызов `inspect` на объект анализа, а
// внутри — регулярные выражения и обход правил (лекция 9, «Цена динамической диспетчеризации»;
// лонгрид 05 «Цена generic-абстракции»).
//
// Трейт совместим с `dyn` (dyn compatible): в методах нет обобщённых параметров и нет `Self` по
// значению (лекция 9).
pub trait Detector: Send + Sync {
    // Имя детектора для отчёта.
    fn name(&self) -> &'static str;

    // Проверить один объект анализа и дописать срабатывания в `out`. Выходной параметр `&mut Vec`
    // вместо возврата `Vec<Alert>`: обычно срабатываний нет, и так не создаётся пустой вектор на
    // каждый вызов каждого детектора.
    fn inspect(&self, flow: &Flow, subject: &Subject<'_>, out: &mut Vec<Alert>);
}
