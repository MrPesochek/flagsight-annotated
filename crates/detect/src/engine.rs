//! Движок анализа: объединяет извлечение признаков и набор детекторов в один объект.
//!
//! `Engine` создаётся из набора правил и после этого не меняется: у всех его методов `&self`.
//! Поэтому один Engine можно одновременно использовать из нескольких потоков, просто раздав им
//! ссылки (или Arc) — блокировка для него самого не нужна. Чтобы поменять правила на ходу,
//! приложение не изменяет Engine, а строит новый и подменяет указатель (см. `SharedEngine` в
//! apps/flagsight/src/analysis.rs).
//!
//! Единственное изменяемое состояние анализа — статистика клиентов. Она не хранится в Engine, а
//! передаётся снаружи как `&Mutex<ClientTracker>`: так она переживает замену Engine при
//! перезагрузке правил и явно видна в сигнатурах.

// Mutex — примитив внутренней изменяемости для многопоточной среды: позволяет менять данные через
// разделяемую ссылку `&Mutex<T>`, пуская к ним по одному потоку (лекция 7; лекция 10; лонгрид 10
// «Общий доступ и изменяемость»).
use std::sync::{Arc, Mutex, PoisonError};

use flagsight_flow::Flow;
use regex::bytes::Regex;

use crate::clients::ClientTracker;
use crate::detector::{Alert, Detector};
use crate::detectors::{FlagLeak, Hints, RuleMatch};
use crate::error::RuleError;
use crate::features::{Extractor, Subject};
use crate::rules::RuleSet;

// Поля приватные: состав детекторов меняется только через конструктор и `with_detector`.
pub struct Engine {
    extractor: Extractor,
    // Разнотипные детекторы в одном векторе. `Box<dyn Detector>` — «жирный» указатель из двух слов:
    // адрес объекта в куче и адрес таблицы виртуальных методов (vtable) его типа. В таблице —
    // адреса `name` и `inspect` именно для этого типа, а также размер, выравнивание и деструктор
    // (лекция 9).
    detectors: Vec<Box<dyn Detector>>,
    rules: Arc<RuleSet>,
}

// Результат анализа одного соединения: объекты с признаками (заимствуют у Flow) и срабатывания
// (владеющие).
#[derive(Debug)]
pub struct Analysis<'a> {
    pub subjects: Vec<Subject<'a>>,
    pub alerts: Vec<Alert>,
}

impl Engine {
    // Сборка движка. Регулярное выражение флага компилируется здесь, один раз.
    pub fn new(rules: RuleSet) -> Result<Self, RuleError> {
        // `map_err(RuleError::FlagRegex)` — конструктор варианта передан как функция: он и есть
        // функция `fn(regex::Error) -> RuleError`.
        let flag = Regex::new(&rules.flag_regex).map_err(RuleError::FlagRegex)?;
        let rules = Arc::new(rules);
        // Тип вектора указан явно, чтобы каждый `Box<FlagLeak>`, `Box<RuleMatch>`, `Box<Hints>` был
        // приведён к `Box<dyn Detector>` (unsized coercion). Без аннотации компилятор вывел бы тип
        // по первому элементу и отверг остальные. Порядок детекторов — порядок срабатываний при
        // равной серьёзности.
        let detectors: Vec<Box<dyn Detector>> = vec![
            Box::new(FlagLeak::new(flag.clone())),
            Box::new(RuleMatch::new(Arc::clone(&rules))),
            Box::new(Hints),
        ];
        Ok(Self {
            extractor: Extractor::new(flag),
            detectors,
            rules,
        })
    }

    // Добавить свой детектор — тот же приём «строителя» с `self` по значению:
    // `Engine::new(rules)?.with_detector(Box::new(MyDetector))`. Задел на следующие этапы.
    pub fn with_detector(mut self, detector: Box<dyn Detector>) -> Self {
        self.detectors.push(detector);
        self
    }

    // `&self.rules` имеет тип `&Arc<RuleSet>`, а возвращается `&RuleSet` — работает deref coercion:
    // наружу не протекает, что внутри Arc.
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub fn detector_names(&self) -> Vec<&'static str> {
        self.detectors.iter().map(|d| d.name()).collect()
    }

    // Только извлечение признаков (для `inspect` и тестов). Статистика клиентов — под блокировкой.
    pub fn extract<'a>(&self, flow: &'a Flow, clients: &Mutex<ClientTracker>) -> Vec<Subject<'a>> {
        // `lock()` возвращает Result: Err означает, что мьютекс «отравлен» (poisoned) — какой-то
        // поток запаниковал, держа блокировку. По умолчанию принято делать `unwrap()` и падать
        // следом, но у нас `unwrap` запрещён линтером, да и причин падать нет: в трекере лежат
        // счётчики, и недописанное обновление одного клиента не ломает остальные.
        // `PoisonError::into_inner` достаёт guard из ошибки, и работа продолжается (лонгрид 09 «Что
        // происходит после panic!»).
        //
        // `tracker` — MutexGuard: пока он жив, блокировка удерживается; освобождается она
        // автоматически при выходе из функции (RAII, Drop). `&mut tracker` превращается в `&mut
        // ClientTracker` через DerefMut.
        //
        // Блокировка держится на всё время извлечения признаков одного соединения, то есть эта
        // часть работы потоков-анализаторов выполняется по очереди. Параллельно идут детекторы и
        // всё остальное.
        let mut tracker = clients.lock().unwrap_or_else(PoisonError::into_inner);
        self.extractor.extract(flow, &mut tracker)
    }

    // Полный анализ соединения: признаки, затем каждый детектор на каждом объекте.
    pub fn analyze<'a>(&self, flow: &'a Flow, clients: &Mutex<ClientTracker>) -> Analysis<'a> {
        // К этому моменту блокировка трекера уже отпущена (guard жил внутри `extract`): детекторы
        // работают без неё.
        let subjects = self.extract(flow, clients);
        let mut alerts = Vec::new();
        for subject in &subjects {
            for detector in &self.detectors {
                // Динамический вызов: какой именно `inspect` выполнится, определяется во время
                // выполнения по vtable.
                detector.inspect(flow, subject, &mut alerts);
            }
        }
        // Сортировка: сначала самые серьёзные (`b.cmp(&a)` — по убыванию), при равенстве — по
        // времени. `then` склеивает два сравнения. Время — f64, у него нет `Ord`, поэтому
        // `total_cmp` (полный порядок, определённый и для NaN).
        alerts.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.ts.total_cmp(&b.ts)));
        Analysis { subjects, alerts }
    }
}
