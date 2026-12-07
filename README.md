# kvass — Zig 0.16 port

This is a 1:1 functional port of the Go `kvass` personal key-value store to Zig
0.16 (`0.16.0-dev.2368+380ea6fb5`). The original CLI, SQLite database format,
CRDT/Lamport merge rules, AES-256-GCM sync protocol, HTTP endpoints and terminal
QR output are preserved.

## Original project

All credit for the original design and implementation goes to
**[maxmunzel/kvass](https://github.com/maxmunzel/kvass)**, the public Go
repository this port is based on. See the
[original README](https://github.com/maxmunzel/kvass#readme) for the original
project documentation and examples. This repository is an independent Zig
reimplementation and is not affiliated with the original author.

## Build and run

```powershell
zig build                 # produces zig-out/bin/kvass(.exe)
zig build test            # 21 unit tests (Go test suite ported + extras)
zig build run -- ls       # run a command directly
```

No external dependencies at runtime. SQLite 3.49.1 is vendored as the official
amalgamation in `vendor/sqlite/` and compiled into the binary (same schema and
on-disk format as the Go version).

## Platform support

* **Windows (x86_64):** built and tested natively — `zig build`, `zig build test`,
  CLI commands, sync and QR output all verified.
* **Linux:** cross-compiles cleanly for `x86_64-linux-gnu`, `x86_64-linux-musl`
  and `aarch64-linux-gnu`, including the test binaries. Runtime behavior has not
  been verified here because no Linux environment was available; on Linux the
  default database path uses `$HOME/.kvassdb.sqlite` and the server log uses
  `localtime_r`.

```powershell
zig build -Dtarget=x86_64-linux-gnu
```

## Prebuilt binaries

Optimized (`ReleaseSafe`) binaries are attached to each
[GitHub release](https://github.com/zQueal/kvass-zig/releases/latest):

| File | Platform |
| --- | --- |
| `kvass-<version>-x86_64-windows.exe` | Windows x86_64 |
| `kvass-<version>-x86_64-linux-gnu` | Linux x86_64 (glibc, dynamically linked) |
| `kvass-<version>-x86_64-linux-musl` | Linux x86_64 (musl, statically linked) |
| `kvass-<version>-aarch64-linux-gnu` | Linux ARM64 (glibc, dynamically linked) |
| `kvass-<version>-aarch64-linux-musl` | Linux ARM64 (musl, statically linked) |

`SHA256SUMS.txt` is included with each release; verify with
`sha256sum -c SHA256SUMS.txt` (or `Get-FileHash` on Windows).

## Source layout

| File | Go counterpart |
| --- | --- |
| `src/main.zig` | `kvass.go` (entry point / exit codes) |
| `src/cli.zig` | `src/cli.go` (teris-io/cli-compatible parser, usage, commands) |
| `src/model.zig` | `src/model.go` (KvEntry, CRDT comparison, JSON wire format) |
| `src/persist.zig` | `src/sqlite_persistance.go` (SQLite schema, queries, state) |
| `src/crypto.zig` | AES-256-GCM helpers from `sqlite_persistance.go` |
| `src/sync.zig` | `src/server.go` + push/pull client in `sqlite_persistance.go` |
| `src/qr.zig` | `go-qrcode` + `qrcode-terminal` (pure-Zig QR encoder/renderer) |
| `src/tests.zig` | `src/*_test.go` |

## Commands

`ls`, `get`, `set`, `rm`, `url`, `qr`, `config show|key|pid|remote`, `serve`,
plus `--db=...`, `--bind=...`, `--help`. Parsing, usage text and error messages
follow teris-io/cli v1.0.1 (including the exit code 1 when invoked with no
arguments).

## Verified

* `zig build test` — all 16 tests pass (crypto roundtrip, state/entry JSON,
  CRDT tuple, 100-update overwrite test, push/merge test, key deletion, QR).
* Full sync smoke test: two DBs with a shared key, `serve` on
  `127.0.0.1:34521`, push/pull in both directions, `ls`, `url`, `qr`, binary
  values from stdin.
* A database created in the exact Go schema/state-JSON format is read
  correctly by the Zig binary (and vice versa).

## Improvements over the initial port (1:1 behavior retained by default)

* **Concurrent server.** Each accepted connection gets its own thread, as with
  Go's `net/http`. A mutex serializes DB access and Lamport-state updates, so
  the CRDT result is identical. SQLite is compiled with `SQLITE_THREADSAFE=1`
  (serialized mode). Verified with 20 parallel `/get` requests while a slow
  client held a connection open.
* **Local-time startup log.** The `Server started and listening on ...` line
  now uses libc `localtime`, matching Go's `log` timestamp exactly.
* **URL fidelity.** `config remote` now follows Go's `getScheme` /
  `ParseRequestURI` acceptance rules (e.g. `yourserver.com:8000` is kept as an
  opaque URI, while `1.2.3.4:4242` gets the `http://` prefix).
* **Query fidelity.** `/get?q=...` now percent-decodes the token and maps `+`
  to a space, like `url.Query().Get("q")`.
* **Closer error text.** Failed pushes now report
  `Error posting update to server: Post "<url>": <error>`.
* **Opt-in fixes (hidden flags, absent from `--help`).**
  - `--fix-push-flag`: stop inheriting the old row's `NeedsToBePushed` flag, so
    overwriting an existing key is pushed to the server.
  - `--fix-get-newline`: print the missing-key newline to stdout instead of
    Go's stderr.

  Both flags can appear anywhere on the command line; without them, behavior
  is unchanged.

## Deliberate compatibility notes (default mode)

* The Go source uses `select ... order by ... where key = ?` (clause order
  reversed). modernc.org/sqlite accepted it; standard SQLite does not. The Zig
  port uses the equivalent valid order
  `select ... where key = ? order by ...`.
* The Go `UpdateOn` scans the old row's `NeedsToBePushed` flag into the
  *incoming* entry. This quirk is reproduced by default; use `--fix-push-flag`
  to disable it.
* The Go CLI writes a newline to **stderr** when `get` is called on a missing
  key (builtin `println()`); this is preserved by default, use
  `--fix-get-newline` to change it.
* QR output is bit-identical to `skip2/go-qrcode` at ECC level L: mode
  selection (numeric/alphanumeric/byte), version choice, Reed–Solomon blocks,
  and mask penalty rules were ported from the Go source. Differential testing
  against the real Go encoder covered 149 curated + 600 randomized inputs with
  zero mismatches in matrix or ANSI output. The only difference is error
  reporting (Zig error names vs Go error strings).
