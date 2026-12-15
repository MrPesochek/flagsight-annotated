# flagsight-annotated

Учебная копия проекта **flagsight** (анализатор трафика для Attack-Defense CTF на Rust).

Код здесь тот же, что в основном репозитории, но с подробными комментариями на русском,
а в `docs/` лежат разборы каждого этапа: какие концепции Rust использованы, ссылки на
лекции и лонгриды курса и вопросы к защите с ответами.

Каждый этап приходит отдельным pull request'ом.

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
