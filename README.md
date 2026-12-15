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
