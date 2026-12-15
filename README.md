# flagsight-annotated

Учебная копия проекта **flagsight** (анализатор трафика для Attack-Defense CTF на Rust).

Код здесь тот же, что в основном репозитории, но с подробными комментариями на русском,
а в `docs/` лежат разборы каждой итерации: какие концепции Rust использованы, ссылки на
лекции и лонгриды курса и вопросы к защите с ответами.

Каждая итерация приходит отдельным небольшим pull request'ом.

---

# flagsight

Traffic analyzer for Attack-Defense CTF games.

## Build

```sh
cargo build --release
```

## Run

```sh
cargo run -- info dump.pcap
```

Example:

```text
$ flagsight info game.pcap notes.txt
game.pcap: pcap (little-endian, microseconds), 34805 bytes
error: failed to inspect notes.txt: unknown capture magic [5b, 77, 6f, 72]
```

The exit code is 1 if any file could not be inspected.

## Test

```sh
cargo test --workspace
```

See [docs/architecture.md](docs/architecture.md) for the layer structure.
