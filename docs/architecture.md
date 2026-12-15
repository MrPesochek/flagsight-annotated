# Architecture

flagsight is a Cargo workspace split into layers. Dependencies point
towards the domain; the domain depends on nothing of ours.

```text
apps/flagsight  ──►  crates/infrastructure  ──►  crates/application  ──►  crates/domain
       └────────────────────────────────────────────►┘
```

| Crate | Layer | Knows about |
|-------|-------|-------------|
| `flagsight-domain` | domain | capture formats and the rules for recognising them |
| `flagsight-application` | application | use cases; declares the traits it needs from the outside (`CaptureSource`) |
| `flagsight-infrastructure` | infrastructure | files on disk; implements the application traits (`FsCaptures`) |
| `flagsight` | interface | command line, output, exit codes; wires the other crates together |

## Domain types

- `CaptureFormat` with `ByteOrder` and `Precision`: a capture file is either
  pcap (in one of two byte orders and two timestamp resolutions) or pcapng.
  `CaptureFormat::from_magic` is the only way to get one from raw bytes.
- `DomainError`: rules the raw data broke. It is `#[non_exhaustive]` so new
  variants do not break callers.

## Visibility

- Each crate exposes a small set of items through `pub use` in `lib.rs`;
  the modules themselves are private.
- `FileHead` keeps its fields private: the constructor guarantees that a
  magic exists only when the file has at least four bytes.
- `CaptureInfo` has public fields because it is a plain result with no
  invariant to protect.

## Errors

Libraries use `thiserror` enums that keep the original cause as `source`.
The binary uses `anyhow` and adds context with the file name, and prints
the whole chain with `{:#}`.
