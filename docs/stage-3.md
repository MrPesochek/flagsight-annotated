# Этап 3. Отпечаток чекера, цепочки атак и правила блокировки

Этот документ — конспект к третьему этапу `flagsight`: что добавлено, как оно устроено, какие
концепции Rust где применены и что могут спросить на защите. Код в этом репозитории тот же, что в
основном, но с подробными комментариями; документ даёт общую картину, комментарии — детали. Про
захват и сборку TCP см. [stage-1.md](stage-1.md), про признаки, правила и детекторы —
[stage-2.md](stage-2.md).

## 1. Что добавилось

После этапа 2 программа умела сказать «в этом ответе ушёл флаг». Но флаг уходит и чекеру — это его
работа, — и в демо-игре 9 срабатываний из 13 были ложными. Этап 3 отвечает на три вопроса:

- **Кто это был — чекер или соперник?** Новый крейт `flagsight-profile` строит для каждого
  соединения **отпечаток клиента** (TTL, параметры TCP из SYN, порядок и регистр HTTP-заголовков,
  User-Agent, JA3) и сравнивает его с **эталоном чекера**, собранным в начале игры.
- **Как он добрался до флага?** Новый крейт `flagsight-chain` восстанавливает **цепочку атаки**:
  какие запросы тот же участник сделал перед кражей и какие значения из ответов (cookie,
  идентификаторы) подставил в следующие запросы.
- **Что с этим делать?** Команда `ban` печатает готовый скрипт для nftables или iptables: чекер
  разрешён первым правилом, атакующие отброшены на портах сервисов.

Новые команды: `learn`, `chain`, `ban`. У `analyze` появилась опция `--chains`, у всех команд
анализа — `-b/--baseline`. В `rules.yaml` у правила появилось необязательное поле `signature`, в
каталоге признаков — группа `fp.*`.

Числа для демо-игры (`tests/data/game.pcap`): без эталона — 13 срабатываний `flag-in-response`; с
эталоном — 4 кражи (`flag-in-response`, critical) и 9 чтений чекера (`flag-to-checker`, info); три
цепочки атак; три адреса на блокировку, два адреса чекера разрешены.

## 2. Архитектура

### 2.1. Граф крейтов

```
                      apps/flagsight  (CLI, потоки ОС, вывод, отчёт, anyhow)
            /        |          |            \             \
           v         v          v             v             v
  crates/capture  crates/chain  crates/detect  |            |
  (pcap, live)    (события,     (признаки,     |            |
                   акторы,       правила,      |            |
                   зависимости)  детекторы)    |            |
           \           \          /            |            |
            \           v        v             |            |
             \        crates/profile           |            |
              \       (отпечаток, эталон       |            |
               \       чекера, FNV-1a)         |            |
                \            |                 v            |
                 \           └──────────► crates/flow       |
                  \                       (потоки, HTTP)    |
                   \                           |            |
                    └──────────────────────────┴──────► crates/proto
                                                        (zero-copy парсеры)
```

`profile` стоит ниже `detect` и `chain`: обоим нужен отпечаток, но друг о друге они не знают.
`detect` отвечает за «одно соединение — срабатывания», `chain` — за «весь дамп — цепочки». Как и
раньше, библиотеки не печатают, не создают потоков и не знают про командную строку.

### 2.2. Поток данных

```
  learn:    pcap ─► collect_flows ─► Learner::learn ─► Baseline ─► checker.json
                                      (кто клал флаги в окне обучения — тот чекер)

  analyze:  pcap ─► конвейер этапов 1-2 ─► Extractor: признаки fp.* ◄─ Baseline (из checker.json)
                                            FlagLeak: fp.is_checker ? flag-to-checker (info)
                                                                    : flag-in-response (critical)

  chain:    pcap ─► collect_flows ─► collect_events ─► group_actors ─► сессии ─► find_dependencies
                    (Vec<Flow>)      (Vec<Event<'a>>)   (union-find)              └─► ChainReport

  ban:      pcap ─► collect_flows ─► Engine::analyze по всем потокам ─► BanPlan ─► nft / iptables
```

Команды `learn`, `chain` и `ban` читают дамп целиком в память (`pipeline::collect_flows`): эталон
и цепочки строятся по совокупности соединений, а не по одному. Пул потоков этапа 2 они не
используют — анализ идёт в одном потоке.

## 3. Крейт `flagsight-profile`: отпечаток и эталон чекера

### 3.1. Почему отпечаток, а не IP-адрес

В Attack-Defense по IP чекер отличить нельзя:

- у чекера бывает несколько адресов, и они меняются (в демо-игре с четвёртого раунда чекер приходит
  с `10.10.10.7` вместо `10.10.10.1`);
- во многих играх весь трафик идёт через общий шлюз с NAT: чекер и соперники видны с одного адреса;
- организаторы нередко специально прячут чекер среди трафика команд.

При этом ошибка стоит дорого: забанил чекер — сервис считается упавшим, команда теряет очки SLA в
каждом раунде.

Отпечаток описывает не «откуда пришёл клиент», а «как он разговаривает»: какие параметры TCP
выставляет его операционная система и в каком порядке его HTTP-библиотека пишет заголовки. Чекер —
программа, написанная один раз и запускаемая с одной машины, поэтому в каждом раунде выглядит
одинаково. Эксплойт соперника запускается с другой машины и другой библиотекой.

### 3.2. Поля отпечатка и веса

Структура `Fingerprint` (`crates/profile/src/fingerprint.rs`). Все поля — `Option`.

| Поле | Вес | Откуда | Почему различает клиентов |
|---|---|---|---|
| `ttl` | 2.0 | IP-заголовок первого пакета клиента | ОС ставит начальный TTL (Linux 64, Windows 128), каждый маршрутизатор уменьшает на 1; до нас доходит «начальный минус число хопов». У клиентов из разных сетей — разный |
| `window` | 1.0 | SYN-пакет | Начальный размер окна выбирает сетевой стек ОС (и его настройки) |
| `mss` | 1.0 | TCP-опция MSS в SYN | Зависит от MTU канала клиента (1460 для Ethernet, меньше через VPN/туннель) |
| `wscale` | 1.0 | TCP-опция Window Scale в SYN | Зависит от ОС и объёма памяти под буферы |
| `tcp_options` | 2.0 | порядок опций в SYN, например `M,S,T,N,W` | Разные ОС перечисляют опции в разном порядке — на этом основан p0f |
| `dont_fragment` | 0.5 | бит DF в IP-заголовке | Почти у всех современных систем установлен, поэтому вес маленький |
| `user_agent` | 2.0 | первый HTTP-запрос | Называет библиотеку, но подделывается одной строкой |
| `header_order` | 3.0 | имена заголовков первого запроса по порядку, без «переменчивых» | Порядок задаёт HTTP-библиотека; чтобы подделать, надо знать, что копировать |
| `header_case` | 1.0 | `lower` / `canonical` / `mixed` | Стиль написания имён тоже задаёт библиотека |
| `ja3` | 3.0 | TLS ClientHello | Хеш версий, шифров и расширений — отпечаток TLS-библиотеки |

Веса отражают две вещи: насколько примета характерна и насколько трудно её подделать. Сумма весов
для HTTP-соединения — 13.5 (JA3 нет), для «голого» TCP — 7.5.

«Переменчивые» заголовки (`VOLATILE_HEADERS`: `content-length`, `content-type`,
`transfer-encoding`, `cookie`, `authorization`, `origin`) исключены из порядка: их наличие
зависит от запроса, а не от библиотеки. Иначе GET и POST одного чекера дали бы разные отпечатки.

### 3.3. Сравнение: `similarity` и смысл `Option`

```rust
fn compare<T: PartialEq>(&mut self, a: &Option<T>, b: &Option<T>, weight: f64) {
    if let (Some(a), Some(b)) = (a, b) {
        self.total += weight;
        if a == b { self.matched += weight; }
    }
}
```

`similarity = matched / total`, число от 0 до 1. Ключевое решение: поле участвует в сравнении,
**только если оно есть у обоих** отпечатков. `None` значит «нет данных», а не «не совпало»: у
текстового TCP-сервиса нет заголовков, и штрафовать за это чекер нельзя. Если сравнить не удалось
ничего (`total == 0`), сходство 0 — и нет деления на ноль.

Метод обобщённый: один `compare` работает для `u8`, `u16`, `bool`, `String` (мономорфизация).

Примеры из демо-игры (признак `fp.checker_score`, команда `inspect`):

| Клиент | Что совпало с чекером | Сходство |
|---|---|---|
| чекер с нового адреса `10.10.10.7` | всё | 1.0 |
| атакующий 1 (python-requests, как у чекера) | DF, User-Agent, регистр: 3.5 из 13.5 | 0.259 |
| атакующий 2 (curl) | окно, DF: 1.5 из 7.5 (с TCP-профилем) | 0.200 |
| сканер (TCP-опции как у чекера, TTL другой) | всё TCP, кроме TTL: 5.5 из 7.5 | 0.733 |

Порог по умолчанию — 0.85 (`DEFAULT_THRESHOLD`): допускается расхождение не больше чем на 2.0 веса
из 13.5.

### 3.4. Идентификатор отпечатка и FNV-1a

`Fingerprint::id()` — 16 шестнадцатеричных цифр: хеш от TTL, окна, порядка TCP-опций, User-Agent,
порядка заголовков и JA3. Это ярлык для отчётов, правил (`fp.id`) и группировки событий; решение
«чекер или нет» принимается не по нему, а по `similarity`.

Хеш — собственная реализация FNV-1a (`hash.rs`, 15 строк):

```rust
for &byte in *part {
    hash ^= u64::from(byte);
    hash = hash.wrapping_mul(FNV_PRIME);
}
hash ^= 0xff;                       // разделитель частей
hash = hash.wrapping_mul(FNV_PRIME);
```

- **Почему не `DefaultHasher`.** Идентификатор записывается в `checker.json` и в отчёты и должен
  быть одинаковым при каждом запуске и в любой версии Rust. Алгоритм `DefaultHasher` стандартом не
  зафиксирован и может поменяться, а `HashMap` ещё и берёт случайный ключ при каждом запуске
  (защита от HashDoS). FNV-1a задан спецификацией и от запуска не зависит.
- **`wrapping_mul`.** FNV определён как умножение по модулю 2^64. Обычный `*` в отладочной сборке
  при переполнении паникует; `wrapping_mul` явно говорит «переполнение задумано».
- **Разделитель.** Без него `["ab","c"]` и `["a","bc"]` дали бы одинаковый хеш. Байт `0xff` в
  корректном UTF-8 не встречается.

### 3.5. Эталон: `Baseline`, `Profile`, `Verdict`, `Learner`

```rust
pub struct Baseline { pub threshold: f64, pub profiles: Vec<Profile> }
pub struct Profile  { pub id: String, pub fingerprint: Fingerprint,
                      pub flows: u64, pub ips: BTreeSet<IpAddr>, pub ports: BTreeSet<u16> }
pub enum Verdict    { Checker { profile: String, score: f64 }, Unknown { best: f64 } }
```

Все три структуры данных выводят `Serialize`/`Deserialize` — эталон сохраняется в JSON одним
вызовом `serde_json::to_string_pretty` и читается одним `from_str`. Ошибки — enum `BaselineError`
(thiserror) с двумя вариантами, `Io` и `Format`; в каждом — путь к файлу и исходная ошибка в поле
`source`.

`Baseline::classify` сравнивает отпечаток с каждым профилем, берёт максимум (`max_by` с
`f64::total_cmp`) и возвращает `Checker`, если он не ниже порога.

**Эвристика обучения (`Learner`).** Чекер — единственный, кто **кладёт флаги в сервис**. Поэтому:

1. Берём окно обучения — начало захвата (`--until N` секунд), когда сеть между командами ещё
   закрыта.
2. Находим соединения, где в данных **от клиента** есть строка формата флага (`puts_flags`:
   поиск по сырому потоку «к серверу», протокол не важен). Их адреса — адреса чекера. К ним
   добавляются адреса из `--checker-ip`.
3. Все соединения с этих адресов в окне (не только те, где клали флаг) превращаются в профили:
   одинаковый `id` — один профиль со счётчиком.

Атакующий флаги в сервис не кладёт — он их оттуда получает, поэтому в эталон не попадает.

### 3.6. От начала до конца: learn → JSON → classify

```sh
$ flagsight learn tests/data/game.pcap --until 120 -o checker.json
checker addresses: {10.10.10.1}
profile 2f5675182b3d8b35  flows=5  ports={8080}
    ttl=62 win=64240 mss=1460 ws=7 opts=M,S,T,N,W ua="python-requests/2.31.0" headers=host,user-agent,accept-encoding,accept,connection case=canonical
profile b2314378c3123ad8  flows=1  ports={31337}
    ttl=62 win=64240 mss=1460 ws=7 opts=M,S,T,N,W ua="-" headers=- case=-
baseline with 2 profiles written to checker.json
```

За первые две минуты (два раунда) чекер сделал шесть соединений; у них два разных отпечатка —
HTTP-сервис на 8080 и текстовый сервис vault на 31337. Файл `checker.json` (первый профиль):

```json
{
  "threshold": 0.85,
  "profiles": [
    {
      "id": "2f5675182b3d8b35",
      "fingerprint": {
        "ttl": 62,
        "window": 64240,
        "mss": 1460,
        "wscale": 7,
        "tcp_options": "M,S,T,N,W",
        "dont_fragment": true,
        "user_agent": "python-requests/2.31.0",
        "header_order": "host,user-agent,accept-encoding,accept,connection",
        "header_case": "canonical",
        "ja3": null
      },
      "flows": 5,
      "ips": ["10.10.10.1"],
      "ports": [8080]
    },
    ...
```

Дальше файл передаётся опцией `-b`: `analysis::load_baseline` читает его, `Engine::with_baseline`
отдаёт извлекателю признаков, и для каждого соединения считаются `fp.id`, `fp.checker_score`,
`fp.is_checker`. Чекер с адреса `10.10.10.7`, которого в окне обучения не было, получает сходство
1.0 и узнаётся.

## 4. Изменения в `flagsight-detect`

- **Признаки `fp.*`** (`Extractor::fingerprint_features`): `fp.id` (строка), `fp.checker_score`
  (число 0..1), `fp.is_checker` (bool). Без эталона — `0` и `false`. Их можно использовать в
  `rules.yaml`, например правило на конкретный `fp.id`.
- **`Engine::with_baseline(self, Baseline) -> Self`** — метод-строитель: забирает движок по
  значению, кладёт эталон (в `Arc`) в извлекатель и возвращает движок.
- **`FlagLeak`** читает готовый признак `fp.is_checker`: чекеру — `flag-to-checker` уровня Info,
  остальным — `flag-in-response` уровня Critical. Детектор не знает про эталон: вся связь идёт
  через набор признаков.
- **`signature`** — необязательное поле правила (`Option<String>`, `#[serde(default)]`):
  подстрока вредоносного запроса для `ban --format iptables`. `RuleSet::find(name)` находит
  правило по имени.
- Функции `header_order` и `header_case` переехали в `profile` (признак `http.header_order` и
  отпечаток обязаны считаться одним кодом). Побочное изменение: из `http.header_order` теперь
  исключены переменчивые заголовки.

## 5. Крейт `flagsight-chain`: восстановление цепочки атаки

Алгоритм: **события → акторы (union-find) → сессии → утечка → зависимости**.

### 5.1. События (`event.rs`)

Соединение — неудобная единица: в одном keep-alive соединении несколько запросов, а одна атака
идёт через несколько соединений. `collect_events` превращает каждое соединение либо в несколько
событий `Http` (по одному на пару запрос-ответ), либо в одно событие `Raw` (не-HTTP), и сортирует
всё по времени.

```rust
pub enum EventBody<'a> {
    Http(Box<HttpExchange<'a>>),
    Raw { up: &'a [u8], down: &'a [u8] },
}
pub struct Event<'a> {
    pub flow: &'a Flow,          // ссылка на соединение
    pub ts: Timestamp,
    pub body: EventBody<'a>,     // заимствует байты потоков
    pub fingerprint: String,     // id отпечатка
    pub rich_fingerprint: bool,  // есть порядок заголовков или JA3
    pub is_checker: bool,
    pub tokens: Vec<String>,     // cookie, Authorization, Set-Cookie
}
```

- **Время жизни `'a`.** Событие ничего не копирует из соединения; `'a` означает «не может пережить
  `Vec<Flow>`». Компилятор это проверяет.
- **`Box<HttpExchange>`.** Размер enum — размер самого большого варианта. `HttpExchange` — 224
  байта, `Raw` — 32 (два «толстых» указателя). С `Box` весь `EventBody` — 32 байта; события
  сортируются и перекладываются между векторами, так что это прямая экономия на копировании.

### 5.2. Акторы: union-find (`actors.rs`)

Актор — «один участник». События связываются по **любому общему ключу**:

| Ключ | Смысл |
|---|---|
| `ip:<адрес>` | один и тот же адрес клиента |
| `token:<имя=значение>` | одна и та же cookie или Authorization — один вошедший пользователь |
| `fp:<id>` | один и тот же «богатый» отпечаток (не чекер) — один инструмент |
| `checker` | все события, признанные чекером |

Связь транзитивна: A и B делят IP, B и C — cookie, значит A, B, C — один актор. Это задача о
компонентах связности, её решает **система непересекающихся множеств** (`DisjointSet`):

```rust
struct DisjointSet { parent: Vec<usize> }   // parent[i] == i  — корень

fn find(&mut self, x: usize) -> usize {
    let mut root = x;
    while self.parent[root] != root { root = self.parent[root]; }   // 1: дойти до корня
    let mut node = x;
    while self.parent[node] != root {                               // 2: сжать путь
        let next = self.parent[node];
        self.parent[node] = root;
        node = next;
    }
    root
}

fn union(&mut self, a: usize, b: usize) {
    let (ra, rb) = (self.find(a), self.find(b));
    if ra != rb { self.parent[rb.max(ra)] = rb.min(ra); }
}
```

- Каждая группа — дерево; представитель группы — корень. `find` находит корень, `union`
  подвешивает один корень к другому.
- **Сжатие путей**: после `find` все узлы пройденного пути указывают прямо на корень, следующие
  запросы — один шаг. Без этого дерево могло бы выродиться в цепочку.
- **Почему подходит.** Событий N, ключей у каждого несколько. Достаточно помнить для каждого ключа
  первое событие с ним (`HashMap<String, usize>`) и объединять с ним каждое следующее: один проход,
  без попарных сравнений N×N.
- **Почему `Vec<usize>`, а не узлы со ссылками.** Дерево с указателями на родителя в Rust
  потребовало бы `Rc<RefCell<..>>`; индексы в векторе ничего не заимствуют.

### 5.3. Сессии

`split_sessions` делит события актора на сессии. Новая сессия начинается, если:

- с предыдущего события прошло больше `idle_gap` (30 с, опция `--idle-gap`);
- путь запроса похож на регистрацию (`register`, `signup`...);
- путь похож на вход (`login`, `signin`, `auth`...) и предыдущим событием была не регистрация.

Логика: эксплойт каждый раунд проходит сценарий с начала — «зарегистрироваться, войти, украсть».

### 5.4. Утечка и границы цепочки (`report.rs`)

`attack_chains` пропускает актора-чекера, а в каждой сессии остальных ищет **последнее** событие с
флагом в ответе (`rposition`). Нет такого — сессия не атака. Есть — цепочка: все события сессии от
начала до этой утечки включительно.

### 5.5. Зависимости по данным (`deps.rs`)

Для событий сессии по порядку:

1. Запрос разбирается на части с названием места: `path`, `query`, `cookie`, `authorization`,
   `header`, `body` (для не-HTTP — `raw`).
2. Каждое уже известное значение ищется в частях **как отдельный токен** (`contains_token`: слева
   и справа не буква и не цифра — иначе `101` нашлось бы в `1011`). Нашлось — зависимость.
3. Из ответа извлекаются значения, которые сервер сообщил клиенту: `Set-Cookie`, части `Location`,
   листья JSON (рекурсивный `walk_json`), поля `<input>` и ссылки в HTML, токены с цифрами в сыром
   тексте. Фильтр `is_interesting`: число от двух цифр или строка от четырёх символов, не длиннее
   256, не служебное слово; не больше 64 значений из одного ответа.
4. Значение запоминается, только если клиент не присылал его раньше сам (иначе это эхо: сервер
   вернул клиенту его же логин).

Регулярные выражения для HTML лежат в `static ... : LazyLock<Option<Regex>>`: компилируются при
первом обращении, один раз на программу, потокобезопасно; `Option` вместо `unwrap()`.

### 5.6. Результат на демо-игре

```sh
$ flagsight chain tests/data/game.pcap -b checker.json
=== chain 1: 10.60.5.2  5 step(s), 2 flag(s) leaked
 [0] 05:49:10.001  flow 9#0  POST /register -> 200
 [1] 05:49:10.023  flow 9#1  POST /login -> 200
 [2] 05:49:10.045  flow 9#2  GET /api/notes?owner=* -> 200
       uses "a1b2c3d4e5f60718" from [1] (set-cookie session) in cookie
 [3] 05:49:10.067  flow 9#3  GET /api/notes/101 -> 200   FLAG Z95H165Z7Q0467BOID7G14J4OH348Q9=
       uses "a1b2c3d4e5f60718" from [1] (set-cookie session) in cookie
       uses "101" from [2] (json id) in path
 [4] 05:49:10.089  flow 9#4  GET /api/notes/102 -> 200   FLAG 75XMQ536519CSU3G26Q2L14ER5XGM0J=
       uses "a1b2c3d4e5f60718" from [1] (set-cookie session) in cookie
       uses "102" from [2] (json id) in path

=== chain 2: 10.60.5.2  1 step(s), 1 flag(s) leaked
 [0] 05:50:40.000  flow 15  raw tcp 21 bytes up, 47 bytes down   FLAG AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=

=== chain 3: 10.60.6.2  1 step(s), 1 flag(s) leaked
 [0] 05:50:10.001  flow 13#0  GET /search?q=x%27%20union%20select%20text,1%20from%20notes-- -> 200   FLAG AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=
```

Как читать цепочку 1 (IDOR — доступ к чужим объектам по идентификатору):

- `[0]`, `[1]` — атакующий зарегистрировался и вошёл; ответ на вход выдал cookie `session`;
- `[2]` — с этой cookie (`uses ... from [1] ... in cookie`) запросил список заметок `owner=*`;
  сервис вернул идентификаторы чужих заметок;
- `[3]`, `[4]` — подставил идентификаторы `101` и `102` из ответа `[2]` в путь и получил чужие
  флаги.

Вывод для защиты сервиса: `/api/notes?owner=*` отдаёт чужие идентификаторы, а `/api/notes/<id>` не
проверяет владельца.

Цепочка 2 — тот же адрес, но через 90 секунд (больше `idle_gap`) и к другому сервису: отдельная
сессия. Цепочки идут в порядке акторов, а не времени, поэтому 05:50:40 стоит раньше 05:50:10.
Цепочка 3 — второй атакующий, один запрос с SQL-инъекцией.

С `--full` под каждым шагом печатаются запрос (`>`) и ответ (`<`):

```sh
$ flagsight chain tests/data/game.pcap -b checker.json --full
...
 [2] 05:49:10.045  flow 9#2  GET /api/notes?owner=* -> 200
       uses "a1b2c3d4e5f60718" from [1] (set-cookie session) in cookie
       > GET /api/notes?owner=* HTTP/1.1
       > Host: 10.60.1.2:8080
       > User-Agent: python-requests/2.31.0
       > Accept: */*
       > Cookie: session=a1b2c3d4e5f60718
       < HTTP/1.1 200 OK
       < Server: werkzeug
       < Content-Type: application/json
       < Content-Length: 70
       < 
       < [{"id":100,"owner":"u"},{"id":101,"owner":"u"},{"id":102,"owner":"u"}]
 [3] 05:49:10.067  flow 9#3  GET /api/notes/101 -> 200   FLAG Z95H165Z7Q0467BOID7G14J4OH348Q9=
       uses "a1b2c3d4e5f60718" from [1] (set-cookie session) in cookie
       uses "101" from [2] (json id) in path
       > GET /api/notes/101 HTTP/1.1
       > Host: 10.60.1.2:8080
       > User-Agent: python-requests/2.31.0
       > Accept: */*
       > Cookie: session=a1b2c3d4e5f60718
       < HTTP/1.1 200 OK
       < Server: werkzeug
       < Content-Type: application/json
       < Content-Length: 52
       < 
       < {"id":101,"text":"Z95H165Z7Q0467BOID7G14J4OH348Q9="}
...
=== chain 2: 10.60.5.2  1 step(s), 1 flag(s) leaked
 [0] 05:50:40.000  flow 15  raw tcp 21 bytes up, 47 bytes down   FLAG AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=
       > get 103 x' or '1'='1
       < vault> AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=
       < vault> 
```

Без эталона (`flagsight chain tests/data/game.pcap`) программа предупреждает и выдаёт 8 цепочек: к
трём настоящим добавляются чтения чекера.

## 6. Приложение: новые команды

### 6.1. `analyze --chains` и раздел `chains` в отчёте

```sh
$ flagsight analyze tests/data/game.pcap -b checker.json --chains --report r.json
[CRIT] 05:50:10.001  flow 13#0  10.60.6.2:52000 -> 10.60.1.2:8080  flag-in-response: 1 flag(s) sent to 10.60.6.2: AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=
[HIGH] 05:50:10.001  flow 13#0  10.60.6.2:52000 -> 10.60.1.2:8080  sqli: SQL keywords in request parameters
[CRIT] 05:50:40.000  flow 15  10.60.5.2:51500 -> 10.60.1.2:31337  flag-in-response: 1 flag(s) sent to 10.60.5.2: AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=
[HIGH] 05:50:40.000  flow 15  10.60.5.2:51500 -> 10.60.1.2:31337  sqli: SQL keywords in request parameters
[CRIT] 05:49:10.067  flow 9#3  10.60.5.2:51000 -> 10.60.1.2:8080  flag-in-response: 1 flag(s) sent to 10.60.5.2: Z95H165Z7Q0467BOID7G14J4OH348Q9=
[CRIT] 05:49:10.089  flow 9#4  10.60.5.2:51000 -> 10.60.1.2:8080  flag-in-response: 1 flag(s) sent to 10.60.5.2: 75XMQ536519CSU3G26Q2L14ER5XGM0J=
[MED ] 05:50:30.155  flow 14#7  10.60.7.2:53000 -> 10.60.1.2:8080  path-traversal: rule path-traversal matched
[MED ] 05:50:50.000  flow 17  10.60.1.2:53001 -> 10.60.0.1:53  dns-tunnel: rule dns-tunnel matched

alerts by rule:
       1  dns-tunnel
       4  flag-in-response
       9  flag-to-checker
       2  hint:sqli
       1  hint:traversal
       1  path-traversal
       2  sqli
flag leaks: 4
  flow      9  10.60.5.2:51000  1 flag(s) sent to 10.60.5.2: Z95H165Z7Q0467BOID7G14J4OH348Q9=
  flow      9  10.60.5.2:51000  1 flag(s) sent to 10.60.5.2: 75XMQ536519CSU3G26Q2L14ER5XGM0J=
  flow     13  10.60.6.2:52000  1 flag(s) sent to 10.60.6.2: AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=
  flow     15  10.60.5.2:51500  1 flag(s) sent to 10.60.5.2: AU5I8O4I6SF0KIT60YJ7MYAGYEDWWBB=
packets: 295  decoded: 295  skipped: 0  malformed: 0  bytes: 30061  flows: 19

=== chain 1: 10.60.5.2  5 step(s), 2 flag(s) leaked
 [0] 05:49:10.001  flow 9#0  POST /register -> 200
 ... (те же три цепочки, что у команды chain)

report written to r.json
```

(Порядок строк срабатываний зависит от потоков-анализаторов; сводка и отчёт отсортированы.)
`flag-to-checker` имеет уровень info и при пороге по умолчанию (`--min-severity low`) не
печатается, но в сводке «alerts by rule» виден: 9 чтений чекера, 4 кражи.

С `--chains` `Collector` сохраняет сами соединения (`Collector::keeping_flows`) — без опции они,
как и раньше, уничтожаются сразу после анализа. В отчёте появляется раздел `chains`; один шаг
выглядит так:

```json
{
 "step": 3,
 "ts": 1765000150.067499,
 "time": "05:49:10.067",
 "flow_id": 9,
 "exchange": 3,
 "client": "10.60.5.2:51000",
 "server": "10.60.1.2:8080",
 "title": "GET /api/notes/101 -> 200",
 "request": "GET /api/notes/101 HTTP/1.1\nHost: 10.60.1.2:8080\nUser-Agent: python-requests/2.31.0\nAccept: */*\nCookie: session=a1b2c3d4e5f60718\n",
 "response": "HTTP/1.1 200 OK\nServer: werkzeug\nContent-Type: application/json\nContent-Length: 52\n\n{\"id\":101,\"text\":\"Z95H165Z7Q0467BOID7G14J4OH348Q9=\"}",
 "flags": ["Z95H165Z7Q0467BOID7G14J4OH348Q9="],
 "uses": [
  { "from_step": 1, "to_step": 3, "value": "a1b2c3d4e5f60718", "source": "set-cookie session", "used_in": "cookie" },
  { "from_step": 2, "to_step": 3, "value": "101", "source": "json id", "used_in": "path" }
 ]
}
```

### 6.2. `ban`: правила файрвола

`ban::plan` прогоняет все соединения через движок и собирает `BanPlan`:

- `checkers` — адреса из эталона плюс адреса всех соединений, чей отпечаток признан чекером;
- `attackers` — адрес → имена правил: срабатывания с `ban: true`, а с `--leaks` — ещё и любая
  утечка уровня Critical; адрес из `checkers` сюда не попадает никогда;
- `ports` — порты сервисов, на которых замечены атаки;
- `signatures` — имя правила → строка `signature` из `rules.yaml`.

Генераторы `nftables` и `iptables` — чистые функции от плана.

```sh
$ flagsight ban tests/data/game.pcap -b checker.json --leaks
#!/usr/sbin/nft -f
# flagsight: 3 attacker(s), 2 checker address(es)
#   10.60.5.2: flag-in-response, sqli
#   10.60.6.2: flag-in-response, sqli
#   10.60.7.2: path-traversal
# payload signatures need --format iptables (nft has no string match)
table inet flagsight
delete table inet flagsight
table inet flagsight {
    set checker4 {
        type ipv4_addr
        elements = { 10.10.10.1, 10.10.10.7 }
    }
    set checker6 {
        type ipv6_addr
    }
    set attackers4 {
        type ipv4_addr
        elements = { 10.60.5.2, 10.60.6.2, 10.60.7.2 }
    }
    set attackers6 {
        type ipv6_addr
    }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr @checker4 accept
        ip6 saddr @checker6 accept
        ip saddr @attackers4 tcp dport { 8080, 31337 } drop
        ip6 saddr @attackers6 tcp dport { 8080, 31337 } drop
    }
}
3 attacker(s) banned, 2 checker address(es) allowed
```

Разбор:

- Комментарии в начале — кого и за что. Без `--leaks` у первых двух адресов осталось бы только
  `sqli` (сканер банится за `path-traversal` в обоих случаях).
- `table inet flagsight` / `delete table inet flagsight` / `table inet flagsight { ... }` — приём
  для повторного запуска: объявить таблицу (создаётся, если её нет), удалить, создать заново.
  `nft -f` применяет файл атомарно. Таблица отдельная: чужие правила не затронуты, отмена — одна
  команда `nft delete table inet flagsight`. Семейство `inet` — и IPv4, и IPv6.
- Четыре множества (`set`): чекер и атакующие, отдельно для IPv4 и IPv6. Пустое множество
  печатается без строки `elements` — `elements = { }` было бы синтаксической ошибкой.
- Цепочка `input`: приоритет `-10` (раньше стандартной filter), политика `accept`.
- **Чекер — первым правилом.** Правила проверяются сверху вниз, первое решение окончательно для
  этой цепочки. Если чекер и атакующий за одним адресом или чекер ошибочно попал в атакующие,
  `accept` сработает раньше `drop`. Адрес `10.10.10.7` в эталоне не записан — он найден по
  отпечатку.
- Атакующие отбрасываются только на портах сервисов, а не целиком.

```sh
$ flagsight ban tests/data/game.pcap -b checker.json --format iptables
#!/bin/sh
set -e
# flagsight: 3 attacker(s), 2 checker address(es)
iptables -N FLAGSIGHT 2>/dev/null || iptables -F FLAGSIGHT
iptables -C INPUT -j FLAGSIGHT 2>/dev/null || iptables -I INPUT -j FLAGSIGHT
ip6tables -N FLAGSIGHT 2>/dev/null || ip6tables -F FLAGSIGHT
ip6tables -C INPUT -j FLAGSIGHT 2>/dev/null || ip6tables -I INPUT -j FLAGSIGHT
iptables -A FLAGSIGHT -s 10.10.10.1 -j RETURN
iptables -A FLAGSIGHT -s 10.10.10.7 -j RETURN
iptables -A FLAGSIGHT -s 10.60.5.2 -p tcp -m multiport --dports 8080,31337 -j DROP  # sqli
iptables -A FLAGSIGHT -s 10.60.6.2 -p tcp -m multiport --dports 8080,31337 -j DROP  # sqli
iptables -A FLAGSIGHT -s 10.60.7.2 -p tcp -m multiport --dports 8080,31337 -j DROP  # path-traversal
iptables -A FLAGSIGHT -p tcp -m multiport --dports 8080,31337 -m string --algo bm --icase --string '../' -j DROP  # path-traversal
ip6tables -A FLAGSIGHT -p tcp -m multiport --dports 8080,31337 -m string --algo bm --icase --string '../' -j DROP  # path-traversal
iptables -A FLAGSIGHT -p tcp -m multiport --dports 8080,31337 -m string --algo bm --icase --string 'union select' -j DROP  # sqli
ip6tables -A FLAGSIGHT -p tcp -m multiport --dports 8080,31337 -m string --algo bm --icase --string 'union select' -j DROP  # sqli
3 attacker(s) banned, 2 checker address(es) allowed
```

Разбор:

- `set -e` — остановиться на первой ошибке.
- `-N FLAGSIGHT || -F FLAGSIGHT` — создать свою цепочку или очистить существующую; `-C INPUT ... ||
  -I INPUT ...` — вставить переход в неё первым правилом INPUT, если его ещё нет. Скрипт можно
  запускать повторно.
- Чекер — `RETURN`, а не `ACCEPT`: «выйти из нашей цепочки и продолжить в INPUT». Наши блокировки
  его не касаются, но и остальные правила администратора мы не обходим.
- Блокировка по адресу: `-m multiport --dports` — список портов одним правилом.
- **Сигнатуры** — только в iptables: `-m string --algo bm --icase --string '...'` ищет подстроку в
  каждом пакете (Бойер — Мур, без учёта регистра) и отбрасывает его **от любого адреса** — это
  защита от того же эксплойта с нового IP. Эти правила стоят после `RETURN` для чекера.
- **Экранирование.** Сигнатура приходит из `rules.yaml` и попадает в скрипт, который запустят от
  root. `shell_quote` заключает её в одинарные кавычки (внутри них sh ничего не интерпретирует), а
  саму одинарную кавычку заменяет на `'\''` — закрыть, экранированная кавычка, открыть.

Итоговая строка и предупреждения идут в stderr, скрипт — в stdout, так что работает
`flagsight ban ... | nft -f -`; опция `-o` пишет скрипт в файл. Без `--baseline` команда
предупреждает: `warning: no --baseline, the checker is not protected from bans` — и с `--leaks`
в списке на блокировку оказываются оба адреса чекера.

## 7. Как запускать

```sh
# Проверки
cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 1. Эталон чекера по первым двум минутам игры
cargo run -p flagsight -- learn tests/data/game.pcap --until 120 -o checker.json
# то же, если адрес чекера известен заранее
cargo run -p flagsight -- learn tests/data/game.pcap --until 120 --checker-ip 10.10.10.1

# 2. Анализ с эталоном: чтения чекера больше не critical; цепочки в отчёте
cargo run -p flagsight -- analyze tests/data/game.pcap -b checker.json --chains --report r.json
cargo run -p flagsight -- analyze tests/data/game.pcap -b checker.json --min-severity info

# 3. Цепочки атак: кратко, полностью, в JSON
cargo run -p flagsight -- chain tests/data/game.pcap -b checker.json
cargo run -p flagsight -- chain tests/data/game.pcap -b checker.json --full
cargo run -p flagsight -- chain tests/data/game.pcap -b checker.json --json

# 4. Правила блокировки
cargo run -p flagsight -- ban tests/data/game.pcap -b checker.json --leaks
cargo run -p flagsight -- ban tests/data/game.pcap -b checker.json --format iptables -o ban.sh

# Отпечаток и сходство с чекером для одного соединения
cargo run -p flagsight -- inspect tests/data/game.pcap 13 -b checker.json
```

Тесты этапа: `crates/profile` (хеш, сходство, обучение — 7 тестов), `crates/chain` (union-find,
токены, фильтр значений и интеграционный тест на демо-игре), `apps/flagsight/src/ban.rs` (порядок
правил, экранирование), `crates/detect/tests/default_rules.rs`
(`checker_reads_are_not_leaks_with_baseline`: 4 утечки и 9 чтений чекера).

## 8. Концепции Rust: где в коде и где в курсе

Лонгриды: `https://cu.wiki.rracoon.ru/articles/<slug>`.

| Концепция | Где в коде | Лекция / лонгрид |
|---|---|---|
| Структуры со ссылками, время жизни в типе | `Event<'a> { flow: &'a Flow, body: EventBody<'a> }`, `Session<'a>`, `Actor<'a>`; `collect_events<'a>(&'a [Flow], ..) -> Vec<Event<'a>>` | лекция 8; [лонгрид 01](https://cu.wiki.rracoon.ru/articles/zero-copy-art), [лонгрид 13](https://cu.wiki.rracoon.ru/articles/lifetime-variance) |
| Граница «заимствованное → собственное» | `ChainReport`/`StepReport` из одних `String`/`Vec`; `Fingerprint` со `String` | лекция 2; лекция 8 |
| Размер enum, `Box` для большого варианта | `EventBody::Http(Box<HttpExchange>)`: 224 → 32 байта | лекция 7 (`Box`); лекция 9 (Data Layout) |
| `Cow`: владеть или заимствовать | `Event::request_bytes -> Cow<'a, [u8]>`, `response_bytes`, `deps::request_parts -> Vec<(&str, Cow<str>)>`, `String::from_utf8_lossy` | лекция 8; [лонгрид 12](https://cu.wiki.rracoon.ru/articles/cow-own-or-borrow) |
| Перечисления с данными, `matches!`, исчерпывающий `match` | `Verdict`, `EventBody`, `BaselineError`, `BanFormat`; `walk_json` по `serde_json::Value` | лекция 3 |
| `Option` как «нет данных»; комбинаторы | поля `Fingerprint`; `Weight::compare`; `as_deref`, `map_or`, `is_some_and`, `is_none_or`, `and_then`, `transpose` в `load_baseline` | лекция 3; лекция 1 |
| Обобщения и ограничения трейтов | `compare<T: PartialEq>`, `show<T: Display>`, `Learner::new(.., impl IntoIterator<Item = IpAddr>)`, `nft_set(.., impl Iterator<Item = &'a IpAddr>)` | лекция 4; [лонгрид 05](https://cu.wiki.rracoon.ru/articles/generic-abstraction-cost), [лонгрид 06](https://cu.wiki.rracoon.ru/articles/bound-at-point-of-use) |
| Замыкания `FnMut`, передача `&mut impl FnMut` | `push` в `produced_values`, `walk_json(.., push: &mut impl FnMut(&str, String))`; приёмник в `collect_flows` | лекция 4; [лонгрид 10](https://cu.wiki.rracoon.ru/articles/shared-access-and-mutability) |
| Трейты `Display`, `Default` вручную | `impl Display for Fingerprint`; `impl Default for Baseline` (порог 0.85, а не 0.0), `ChainConfig` | лекция 4 |
| derive-макросы serde | `Fingerprint`, `Profile`, `Baseline` (`Serialize + Deserialize`), `ChainReport`, `StepReport`, `Dependency`; `#[serde(default)]` у `signature` | лекция 12 |
| Ошибки библиотеки: thiserror, `source`, контекст | `BaselineError::{Io, Format}` с `path` и `source`; `map_err` вместо `#[from]`; `with_context` в приложении | лекция 5; [лонгрид 07](https://cu.wiki.rracoon.ru/articles/error-as-public-contract), [лонгрид 02](https://cu.wiki.rracoon.ru/articles/question-mark-operator-internals) |
| Отказ от `unwrap`: `let ... else`, `Option<Regex>` | `LazyLock<Option<Regex>>` в `deps.rs`; `let Some(..) else` в `learn::run`, `attack_chains`, `produced_values` | лекция 5; [лонгрид 09](https://cu.wiki.rracoon.ru/articles/panic-unwinding-abort) |
| `static` и ленивая инициализация | `static HTML_INPUT: LazyLock<..>` (std, потокобезопасно, один раз) | лекция 10 (Sync); в лекциях `LazyLock` не разбирался |
| Строитель с `self` по значению | `Engine::with_baseline(mut self, ..) -> Self`; `Collector::keeping_flows` (struct update) | лекция 3 (Строитель); лекция 12 |
| `Arc` для неизменяемых общих данных | `Extractor.baseline: Option<Arc<Baseline>>` | лекция 7; лекция 10; [лонгрид 11](https://cu.wiki.rracoon.ru/articles/rc-counter-arc-cost) |
| Индексы вместо ссылок (обход borrow checker) | `DisjointSet { parent: Vec<usize> }`; `Baseline::add` (сначала индекс, потом `&mut`) | лекция 8 (Проблемы Borrow Checker); лекция 9 (layout коллекций) |
| Целочисленная арифметика: `wrapping_*`, `saturating_*`, `From` вместо `as` | `fnv1a` (`wrapping_mul`, `u64::from(byte)`); `learn::run` (`saturating_add/mul`) | [лонгрид 15](https://cu.wiki.rracoon.ru/articles/bitmasks-and-as-operator); `wrapping_add` встречается в [лонгриде 14](https://cu.wiki.rracoon.ru/articles/array-of-structs-vs-struct-of-arrays) |
| `f64`: нет `Ord`, `total_cmp` | `Baseline::classify` (`max_by`), `derive(PartialEq)` без `Eq` у `Baseline` | лекция 4 (трейты `PartialOrd` / `Ord`) |
| Коллекции: `BTreeMap/BTreeSet` ради порядка, `HashMap` + Entry API | `BanPlan`, `Profile.ips`, `known` в `find_dependencies`; `first_by_key`, `slot_of_root.entry(..).or_insert_with(..)` | лекция 8 |
| Модули и workspace | два новых крейта, `pub use` в `lib.rs`, три модуля команд в приложении | лекция 5 |
| Запись в `String` через `fmt::Write` | `writeln!(out, ..)` в `ban.rs`, `report::render`; `use std::fmt::Write as _` | лекция 4 (трейты) |

Трейт-объектов (`dyn`) на этом этапе не добавилось: отпечаток, события и план блокировки —
конкретные типы; обобщения там, где нужны, статические.

## 9. Известные ограничения

- **Одинаковые TCP-стеки.** Большинство участников — Linux с настройками по умолчанию: окно, MSS,
  масштаб, порядок опций и DF у них совпадают. Различает их только TTL (число хопов), а в игре с
  общим шлюзом и он одинаков. Поэтому соединение **без HTTP и TLS** (текстовый сервис) от такого
  клиента получает сходство 1.0 с TCP-профилем чекера.
- **Бедный профиль в эталоне ослабляет весь эталон.** `classify` берёт максимум по профилям, а
  отсутствующие поля не сравниваются. Если чекер проверяет не-HTTP сервис, в эталоне есть профиль
  из одних TCP-полей — и с ним сравнивается любое соединение, в том числе HTTP: заголовки при этом
  не учитываются. В демо-игре сканер набирает 0.733 именно так; совпади у него TTL — стал бы
  «чекером».
- **Атакующий может скопировать почерк чекера.** Заголовки и их порядок видны в собственном
  трафике любой команды; повторить их в эксплойте несложно. TTL и TCP-параметры подделать труднее,
  но возможно. Тогда его кражи получат уровень info, а адрес — место в списке разрешённых.
- **Обучение доверяет окну.** Любой, кто в окне обучения прислал строку формата флага, считается
  чекером. Если сеть уже открыта (или `--until` не задан), атакующий, отправивший «флаг» в запросе,
  попадёт в эталон.
- **Связывание по IP склеивает участников.** За одним адресом (NAT, общий шлюз команды) все
  клиенты — один актор. Хуже: если хоть одно событие с адреса признано чекером, весь актор считается
  чекером и его цепочки не показываются.
- **Эвристики цепочек.** Сессия режется по паузе в 30 секунд и по словам `register`/`login` в
  пути; медленная атака или сервис с другими адресами входа разрежутся неверно (`/author` содержит
  `auth`). Цепочка — все события сессии до последней утечки, включая не относящиеся к делу.
- **Зависимости — буквальное сравнение.** Перекодированное значение (URL-кодирование, base64, JWT)
  не найдётся; короткие числа дают ложные связи; значения из тела запроса в двоичных протоколах не
  разбираются.
- **Сигнатуры в iptables.** Поиск идёт по сырым байтам отдельного пакета: `union%20select` (как в
  демо-атаке) под сигнатуру `union select` не подпадает; строка, разбитая на два сегмента, тоже.
  Обратная сторона — `../` в обычном запросе заблокирует законного пользователя. В nftables
  сигнатуры не выводятся вовсе.
- **Объединение портов в `ban`.** Список портов один на всех атакующих: каждый блокируется на всех
  портах, где замечен хоть кто-то. Блокируется только TCP — атака по UDP попадёт в список адресов,
  но правило на неё не подействует.
- **Память.** `learn`, `chain`, `ban` и `analyze --chains` держат в памяти все соединения дампа;
  для живого захвата цепочки не строятся (`live` пишет в отчёт пустой раздел `chains`).
- **Эталон не перечитывается сам.** В `live` поток перезагрузки следит только за `rules.yaml`;
  новый `checker.json` подхватится лишь вместе с изменением файла правил.
- **Повторная работа.** Отпечаток строится в `detect` на каждое соединение, а в `ban` и `chain` —
  ещё раз; эталон и шаблон флага в `analyze --chains` загружаются и компилируются дважды. На
  размерах учебных дампов это незаметно.

## 10. Вопросы на защите

**1. Почему чекер нельзя отличать по IP-адресу?**
У чекера несколько адресов, и они меняются; во многих играх трафик идёт через NAT, и чекер с
соперниками видны с одного адреса. Отпечаток описывает, как клиент устанавливает соединение и
строит запрос, — это свойство его ОС и библиотеки, а не адреса. В демо-игре чекер с четвёртого
раунда приходит с `10.10.10.7`, которого в эталоне нет, и узнаётся со сходством 1.0.

**2. Из чего состоит отпечаток?**
Десять полей: TTL, окно, MSS, масштаб окна, порядок TCP-опций, бит DF (из SYN-пакета и
IP-заголовка), User-Agent, порядок HTTP-заголовков, регистр их имён (из первого запроса), JA3 (из
TLS ClientHello). Сетевые поля задаёт ядро ОС, HTTP-поля — библиотека.

**3. Почему все поля `Option` и что значит `None`?**
`None` — «у этого соединения такой приметы нет»: у UDP нет SYN, у не-HTTP нет заголовков. При
сравнении поле учитывается, только если оно `Some` у обоих отпечатков; иначе чекер, проверяющий
текстовый сервис, штрафовался бы за отсутствие заголовков. Обратная сторона: чем меньше полей, тем
легче совпасть (см. ограничения).

**4. Как считается сходство и откуда веса?**
`matched / total`, где `total` — сумма весов сравнимых полей, `matched` — совпавших. Веса: 3.0 —
порядок заголовков и JA3 (характерны, трудно подделать); 2.0 — TTL, порядок TCP-опций, User-Agent;
1.0 — окно, MSS, масштаб, регистр; 0.5 — DF (почти у всех одинаков). Веса подобраны вручную, это
экспертная оценка, а не обученная модель.

**5. Атакующий поставил User-Agent как у чекера. Что будет?**
Совпадёт 2.0 веса из 13.5. В демо-игре у первого атакующего именно так: сходство 0.259 (совпали
User-Agent, DF и регистр), порог 0.85. Это проверяет тест `spoofed_user_agent_is_not_enough`.

**6. Зачем из порядка заголовков убраны Content-Length, Cookie и другие?**
Их наличие зависит от запроса: Content-Length и Content-Type есть только у запросов с телом, Cookie
появляется после входа. Без фильтра GET и POST одного чекера давали бы разные отпечатки и разные
профили.

**7. Почему свой хеш FNV-1a, а не `DefaultHasher` из std?**
Идентификатор отпечатка сохраняется в файл и отчёты и должен быть одинаковым всегда. Алгоритм
`DefaultHasher` не зафиксирован и может измениться между версиями Rust, а `RandomState` у
`HashMap` при каждом запуске берёт случайный ключ. FNV-1a задан спецификацией: XOR с байтом,
умножение на простое число.

**8. Что делает `wrapping_mul` и почему не `*`?**
Умножение по модулю 2^64 — старшие биты отбрасываются. Так определён FNV. Обычный `*` в отладочной
сборке паникует при переполнении, в release — заворачивается молча; поведение зависело бы от
профиля. `wrapping_mul` делает намерение явным и одинаковым везде.

**9. Зачем в хеше `hash ^= 0xff` после каждой части?**
Разделитель. Хешируются шесть строк подряд; без разделителя наборы `["ab","c"]` и `["a","bc"]`
дали бы один поток байт и один хеш. `0xff` не встречается в корректном UTF-8, поэтому не может
оказаться внутри части. Тест `stable_and_separator_aware`.

**10. FNV-1a не криптографический. Это проблема?**
Нет: идентификатор — ярлык для человека и ключ группировки, а не средство защиты. Решение «чекер
или нет» принимает `similarity` по самим полям. Намеренная коллизия `id` дала бы атакующему разве
что склейку его событий с чужими в анализаторе цепочек (чекер по `fp:` не связывается вообще).

**11. Как программа узнаёт, кто чекер, если ей этого не сказали?**
Эвристика `Learner`: чекер — единственный, кто кладёт флаги в сервис. В окне обучения (начало
игры, сеть закрыта) ищутся соединения, где строка формата флага есть в данных **от клиента**; их
адреса — чекер; все соединения с этих адресов в окне дают профили. Если чекер флаги в окне не клал,
есть `--checker-ip`.

**12. Почему `learn` берёт все соединения чекера, а не только те, где он клал флаг?**
Чекер ещё читает флаги и проверяет другие сервисы, и у этих соединений свои отпечатки. В
демо-игре флаг кладётся по HTTP, а сервис vault чекер только читает — его TCP-профиль попал в
эталон только потому, что учтены все соединения с адреса.

**13. Как эталон попадает в JSON и обратно?**
`#[derive(Serialize, Deserialize)]` у `Baseline`, `Profile`, `Fingerprint`: процедурный макрос
serde генерирует код обхода полей. `save` — `serde_json::to_string_pretty` + `fs::write`, `load` —
`read_to_string` + `from_str`; тип результата serde узнаёт из сигнатуры. `Option` пишется как
значение или `null`, `BTreeSet<IpAddr>` — как отсортированный массив строк.

**14. Как устроены ошибки `BaselineError` и почему нет `#[from]`?**
Два варианта: `Io` (файл не открылся) и `Format` (не разобрался). В каждом — `path` и `source`.
`#[from]` позволяет только одно поле — исходную ошибку, — а нам нужен ещё путь, которого в
`io::Error` нет. Поэтому ошибки строятся явно через `map_err`. Поле с именем `source` thiserror
сам отдаёт из `Error::source()`, и anyhow печатает всю цепочку.

**15. Почему `Default` для `Baseline` написан вручную?**
`derive(Default)` дал бы `threshold: 0.0` — и чекером считался бы любой клиент. Ручная реализация
ставит `DEFAULT_THRESHOLD` (0.85).

**16. Почему в `Baseline::add` сначала ищется индекс, а потом берётся `&mut`?**
Естественная запись «найти профиль и вернуть `&mut`, а если нет — добавить» не проходит borrow
checker: изменяемая ссылка из поиска считается живой и в ветке, где вектор меняется. Индекс —
число, он ничего не заимствует: `position` → при необходимости `push` → `&mut self.profiles[i]`.

**17. Что делает `transpose()` в `load_baseline`?**
`args.baseline.as_deref().map(|p| Baseline::load(p)...)` даёт `Option<Result<Baseline, E>>`.
`transpose` меняет обёртки местами: `Result<Option<Baseline>, E>`. `None` → `Ok(None)` (опции
нет — не ошибка), `Some(Ok(b))` → `Ok(Some(b))`, `Some(Err(e))` → `Err(e)`. После этого работает
`?`.

**18. Почему `with_baseline(mut self, ..) -> Self`, а не `&mut self`?**
Это строитель: `Engine::new(rules)?.with_baseline(b)` — цепочка без промежуточной изменяемой
переменной. Метод забирает движок, меняет и возвращает. Важнее другое: после сборки движок
заворачивается в `Arc` и раздаётся потокам, и изменить его уже нельзя — настройка возможна только
до этого момента, и тип это гарантирует.

**19. Как детектор `FlagLeak` узнаёт про чекер?**
Через признак. `Extractor` считает `fp.is_checker` и кладёт в `FeatureSet`; детектор читает его
(`features.get("fp.is_checker").is_some_and(|v| v.is_truthy())`) и выбирает имя и уровень
срабатывания. Детектор не зависит от `Baseline` напрямую, а тот же признак доступен правилам в
`rules.yaml`.

**20. Что означает `'a` в `Event<'a>`?**
Событие хранит `&'a Flow` и срезы его потоков. `'a` — время жизни этих заимствований: событие не
может пережить `Vec<Flow>`. Сигнатура `collect_events<'a>(flows: &'a [Flow], baseline:
Option<&Baseline>) -> Vec<Event<'a>>` говорит, что результат заимствует у `flows` и не заимствует
у `baseline`. Итоговый `ChainReport` — без времени жизни: там всё скопировано в строки.

**21. Зачем `Box` в `EventBody::Http(Box<HttpExchange<'a>>)`?**
Размер enum — размер наибольшего варианта плюс метка. `HttpExchange` — 224 байта, `Raw` — 32. Без
`Box` каждое событие, включая Raw, несло бы 224 байта; события сортируются (`sort_by_key`) и
перемещаются между векторами — копируется весь размер. С `Box` вариант — один указатель. Цена —
выделение в куче на HTTP-обмен. Clippy на это указывает (`large_enum_variant`).

**22. Почему `request_bytes` возвращает `Cow`?**
Для сырого потока достаточно вернуть срез — `Cow::Borrowed`, без копирования. Для HTTP нужно
склеить цель, заголовки и тело в новый буфер — `Cow::Owned`. `Cow` позволяет одной функции вернуть
оба варианта, а вызывающему — работать с результатом как с `&[u8]`. То же в `request_parts`:
`String::from_utf8_lossy` сама возвращает `Cow<str>` — заимствует, если байты уже корректный UTF-8.

**23. Что такое union-find и почему он здесь?**
Структура для разбиения на непересекающиеся группы с операциями `find` (представитель группы) и
`union` (слить две группы). События надо объединить по любому общему ключу, причём транзитивно —
это поиск компонент связности. Для каждого ключа помним первое событие с ним и объединяем с ним
все следующие: один проход, примерно линейное время, вместо попарного сравнения N² событий.

**24. Что такое сжатие путей и что будет без него?**
В `find` после нахождения корня второй проход переписывает родителя каждого узла пути прямо на
корень. Дерево уплощается, следующие `find` — один шаг. Без сжатия дерево может вытянуться в
цепочку длиной N, и каждый `find` стоил бы O(N). Из-за сжатия `find` принимает `&mut self`.

**25. Почему `DisjointSet` — это `Vec<usize>`, а не дерево из узлов?**
Узлы с указателем на родителя — общее владение с изменением: `Rc<RefCell<Node>>` или unsafe.
Индексы в одном векторе не требуют ни того, ни другого: у вектора один владелец, «ссылка» — число.
Плюс данные лежат подряд — хорошо для кеша.

**26. Чем опасно связывание по отпечатку и как это учтено?**
Два разных участника с одним инструментом склеятся в одного актора. Поэтому по отпечатку
связываются только «богатые» (есть порядок заголовков или JA3 — TCP-поля у половины Linux-машин
одинаковы), события чекера по `fp:` не связываются вовсе, и это отключается
(`ChainConfig::link_by_fingerprint`). Ради этого в демо-игре второму атакующему дали свой почерк.

**27. Как определяются границы сессии и цепочки?**
Сессия: пауза больше 30 секунд, либо запрос регистрации, либо вход не сразу после регистрации.
Цепочка: события сессии от начала до **последнего** ответа с флагом (`rposition`). Сессии без
флага в ответе отбрасываются, актор-чекер пропускается целиком.

**28. Как находятся зависимости между шагами?**
Из каждого ответа извлекаются значения, сообщённые сервером (Set-Cookie, Location, листья JSON,
поля и ссылки HTML, токены с цифрами). Затем каждое известное значение ищется в частях следующих
запросов как отдельный токен. В демо: cookie `a1b2c3d4e5f60718` из ответа на вход найдена в
заголовке Cookie, а `101` из JSON-списка — в пути `/api/notes/101`.

**29. Зачем проверка «эхо» и `contains_token`?**
Эхо: если клиент сам прислал значение раньше (логин), а сервер его вернул, сервер ничего не
«сообщил» — без проверки получались бы зависимости от собственных данных. `contains_token` требует
границ слева и справа: иначе `101` нашлось бы в `1011`, а `12` — в любом длинном числе.

**30. Что такое `LazyLock` и почему `Option<Regex>` внутри?**
`static` должен инициализироваться константой, а `Regex::new` выполняется в рантайме. `LazyLock`
(std, с 1.80) хранит замыкание и выполняет его при первом обращении, ровно один раз, даже если
обратились несколько потоков одновременно. `Option` — потому что `Regex::new` возвращает `Result`,
а `unwrap` запрещён линтером: `.ok()` + `if let Some(re)` — при ошибке шаблона этот источник
значений просто не работал бы.

**31. Почему в скрипте блокировки чекер идёт первым?**
Файрвол проверяет правила по порядку, первое подходящее решение — окончательное. Чекер может
оказаться среди «атакующих» (общий NAT, ошибка детектора) или прислать запрос с сигнатурой; правило
`accept`/`RETURN` перед всеми `drop` гарантирует, что его пакеты пройдут. Потерять чекер (SLA в
каждом раунде) дороже, чем пропустить одну атаку. Порядок проверяет тест
`nft_allows_checker_before_dropping`.

**32. Почему в iptables для чекера `RETURN`, а не `ACCEPT`?**
`ACCEPT` принял бы пакет окончательно, в обход остальных правил системы. `RETURN` означает «выйти
из цепочки FLAGSIGHT и продолжить в INPUT»: наши блокировки на чекер не действуют, а чужие правила
администратора продолжают работать.

**33. Зачем `shell_quote` и как он работает?**
Сигнатура из `rules.yaml` подставляется в sh-скрипт, который запускают от root. Без экранирования
строка с `;`, `$()` или кавычкой стала бы командой. В одинарных кавычках sh не интерпретирует
ничего; единственное исключение — сама одинарная кавычка, её заменяют на `'\''` (закрыть кавычки,
экранированная кавычка, открыть снова). Тест: `shell_quote("it's") == "'it'\\''s'"`.

**34. Почему сигнатуры есть только в формате iptables и чем они ограничены?**
В nftables нет простого поиска подстроки в содержимом пакета; у iptables есть модуль `string`.
Ограничения: поиск по сырым байтам одного пакета — URL-кодированная нагрузка (`union%20select`,
как в демо) или разбитая на два сегмента не находится; совпадение в безобидном запросе блокирует
законного пользователя.

**35. Какие слабые места у определения чекера?**
(а) Linux-стеки одинаковы: соединение без HTTP/TLS сравнивается только по TCP-полям и TTL. (б)
`classify` берёт максимум по профилям, и TCP-профиль чекера сравнивается с любым соединением без
учёта заголовков. (в) Заголовки чекера видны всем командам, их можно скопировать. (г) Обучение
считает чекером любого, кто прислал флаг в окне. Поэтому результат — подсказка человеку: `ban`
только печатает скрипт, а порог и эталон можно править руками.
