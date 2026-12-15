# flagsight — учебная версия с комментариями

Это аннотированная копия проекта `flagsight` — анализатора сетевого трафика для Attack-Defense
CTF на Rust. Она нужна для изучения кода и подготовки к защите.

Отличие от основного репозитория одно: здесь в каждом исходном файле и в каждом `Cargo.toml`
добавлены комментарии на русском (а также в `rules.yaml` и в сценарии демо-игры
`tools/gen_demo.py`). Сам код не изменён ни в одной строке — если удалить комментарии,
получится основной репозиторий.

## Как читать

1. Сначала документ этапа: архитектура, поток данных, таблица концепций, вопросы к защите.
2. Затем код в порядке зависимостей: `crates/proto` → `crates/capture` → `crates/flow` →
   `crates/profile` → `crates/detect` → `crates/chain` → `apps/flagsight`. В начале каждого файла комментарий `//!` объясняет, зачем модуль существует.
3. Комментарии ссылаются на материалы курса: «лекция N» и «лонгрид NN «Название»»
   (статьи на `https://cu.wiki.rracoon.ru/articles/`).

## Документы по этапам

| Этап | Документ | Содержание |
|---|---|---|
| 1 | [stage-1.md](stage-1.md) | Workspace, чтение pcap/pcapng и живой захват, zero-copy парсеры протоколов, сборка TCP-потоков, CLI |
| 2 | [stage-2.md](stage-2.md) | Признаки запроса (сеть, HTTP, содержимое, флаги, поведение клиента), правила `rules.yaml`, детекторы через `dyn Detector`, пул потоков, горячая перезагрузка правил, JSON-отчёт |
| 3 | [stage-3.md](stage-3.md) | Отпечаток клиента и эталон чекера (`learn`, FNV-1a, serde), признаки `fp.*`, цепочки атак (события → акторы через union-find → сессии → зависимости по данным), генерация правил nftables/iptables (`ban`) |

## Быстрый старт

```sh
cargo test --workspace
cargo run -p flagsight -- flows tests/data/stage1.pcap
cargo run -p flagsight -- show tests/data/stage1.pcap 1
cargo run -p flagsight -- analyze tests/data/game.pcap --report report.json
cargo run -p flagsight -- inspect tests/data/game.pcap 13
# этап 3: эталон чекера, цепочки атак, правила блокировки
cargo run -p flagsight -- learn tests/data/game.pcap --until 120 -o checker.json
cargo run -p flagsight -- analyze tests/data/game.pcap -b checker.json --chains
cargo run -p flagsight -- chain tests/data/game.pcap -b checker.json --full
cargo run -p flagsight -- ban tests/data/game.pcap -b checker.json --leaks
```
