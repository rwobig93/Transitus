# Fuzzing

Audience: developers running, extending or triaging the cargo-fuzz targets

The `fuzz/` directory is a cargo-fuzz project with eleven targets: two for the terminal engine, three for the RFB decoders, one for RFB screen layouts, one for the SCP wire codec and four for the import parsers. It is its own Cargo workspace (not a member of the root one), so `cargo xtask ci` never builds or lints it; it needs a nightly toolchain and `cargo-fuzz`

| Target | Input | Code under test | Source |
|---|---|---|---|
| `vt_parser` | 4 header bytes (gate policy and flags, rows, columns, feed chunk size) + host byte stream | `TermParser::feed`, with interleaved resize and chunked reflow | [src/vt_parser.rs](src/vt_parser.rs) |
| `grid_ops` | 3 header bytes (scrollback limits, rows, columns) + byte-coded grid, scrollback, reflow and selection operations | `Grid` and `Scrollback` directly, without the parser's clamping | [src/grid_ops.rs](src/grid_ops.rs) |
| `rfb_hextile`, `rfb_zrle`, `rfb_tight` | 3 header bytes (pixel format, width, height) + encoded payload | RFB decoders in `transitus-rfb` | [fuzz_targets/](fuzz_targets) |
| `rfb_desktop_layout` | 8 header bytes (reason, status, width, height) + ExtendedDesktopSize payload | `ExtendedDesktopSize::parse` in `transitus-rfb` (`multimonitor.rs`); every screen must end up inside the framebuffer | [fuzz_targets/](fuzz_targets) |
| `scp_parser` | 2 header bytes (feed chunk size, directories and limits flags, requested name) + the byte stream of an SCP peer | `C`/`D`/`E`/`T` record parser, acknowledgement decoder, download sink decoder and remote path quoting in `transitus-ssh` (`src/scp/wire/`) | [src/scp_parser.rs](src/scp_parser.rs) |
| `import_native` | arbitrary bytes, read as an export file and as a decrypted payload | `Envelope::parse` and `ImportBundle::from_payload` in `transitus-import`; never the Argon2 derivation. A decoded payload must validate | [fuzz_targets/](fuzz_targets) |
| `import_securecrt` | one SecureCRT session `.ini` file | `SecureCrtImporter::parse`; a bundle must validate | [fuzz_targets/](fuzz_targets) |
| `import_putty` | 1 mode byte (modulo 5) + `.reg` export, session file, `PortForwardings` value, `sshhostkeys` file or session name | `PuttyImporter` (`read`), `PortForward::parse_list`, `PuttyHostKey::parse_file` / `known_hosts_line`, `SessionName::decode` | [fuzz_targets/](fuzz_targets) |
| `import_remmina` | 1 mode byte (modulo 3) + `.remmina` profile, `remmina.pref`, or a pref and a profile split by a NUL byte | `RemminaImporter::parse` (with and without password decryption), `RemminaSecret::from_pref` | [fuzz_targets/](fuzz_targets) |

The import targets are scheduled by [ci/fuzz-import.yml](../ci/fuzz-import.yml) and selected with `--target`; their seeds are copies of the `transitus-import` test fixtures (PuTTY and Remmina ones prefixed with the mode byte) plus small native envelopes and payloads. A bundle an importer returns must pass `validate()`

The terminal harnesses assert structural invariants after every step (cursor and scroll region in bounds, history within its limits, every stored row re-wrapped to the current width), so a failed assertion counts as a crash. A panic is a defect in the code under test: fix it there and never catch it in a harness

## Quickstart

Prerequisites: a nightly toolchain and cargo-fuzz (versions confirmed 2026-09-28)

```bash
rustup toolchain install nightly-2026-09-25 --profile minimal
cargo install --locked cargo-fuzz --version 0.13.2
```

Run both terminal targets for one minute each, from the repository root

```bash
cargo xtask fuzz --toolchain nightly-2026-09-25 --seconds 60
```

A clean run ends with `all targets ran without findings`. Pick other targets with `--target`, for example `--target rfb_zrle --seconds 30`; all flags are listed by `cargo xtask fuzz --help`

The targets were built and run on Linux only; on a Windows host run them in the CI image or a Rust container (Git Bash needs `MSYS_NO_PATHCONV=1`), keeping `target/` on a named volume

```bash
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W):/src" -v transitus-fuzz-target:/target \
  -e CARGO_TARGET_DIR=/target -w /src rust:1.98.1-bookworm bash -c \
  "rustup toolchain install nightly-2026-09-25 --profile minimal && \
   cargo install --locked cargo-fuzz --version 0.13.2 && \
   cargo run -p xtask --target-dir /target/xtask -- fuzz --toolchain nightly-2026-09-25 --seconds 60"
```

## How a run works

- `xtask fuzz` passes three corpus directories to libFuzzer: the work corpus (`$CARGO_TARGET_DIR/fuzz-corpus/<target>`, where new inputs are written), the committed seeds in `corpus/<target>/` (never modified) and `regressions/<target>/` when it exists
- Limits per input: 10 s timeout, 2048 MiB resident memory, 128 KiB input length. The scheduled CI job and its tuning knobs are described in [ci/fuzz-scheduled.yml](../ci/fuzz-scheduled.yml)
- A crash, timeout or memory-limit hit writes the reproducer to `artifacts/<target>/` (ignored by git) and fails the run

## Triage a finding

1. Replay it with `cargo +nightly-2026-09-25 fuzz run vt_parser artifacts/vt_parser/<file>` and set `RUST_BACKTRACE=1` for the location
2. Shrink it with `cargo +nightly-2026-09-25 fuzz tmin vt_parser artifacts/vt_parser/<file>`
3. Fix the code under test, then save the shrunk input as `regressions/<target>/<short_name>` so every later run replays it

The regression directory is replayed by `cargo test --manifest-path fuzz/Cargo.toml --lib`, next to the whole seed corpus

## Seeds

The `vt_parser` and `grid_ops` seeds are generated, not hand-edited: [src/seeds.rs](src/seeds.rs) copies the byte scripts from `crates/transitus-term/tests/conformance.rs` (malformed input, gate-routing sequences, vttest-style scripts), adds escape-injection payloads modelled on the 2023 terminal escape-sequence CVE class, and builds grid edge cases (zero and one column, wide clusters, huge scrollback, resize mid-reflow). Regenerate after changing an input layout

```bash
cargo test --manifest-path fuzz/Cargo.toml --lib -- --ignored write_seeds
```

The `scp_parser` seeds (well-formed transfers, the CVE-2019-6111 / CVE-2018-20685 / newline / escape name attacks, size and count limit hits, acknowledgements and quoted paths) come from the same generator. `scp_parser` is not in the default target list of `cargo xtask fuzz` (nor of the scheduled job); select it with `--target scp_parser`. It compiles only the self-contained `crates/transitus-ssh/src/scp/wire/` module into the fuzz crate (by `#[path]`), not the SSH stack

The RFB seeds in `corpus/rfb_*` come from the ignored `write_fuzz_seeds` tests in `crates/transitus-rfb`

## Layout

- `Cargo.toml`, `Cargo.lock` - fuzz workspace root, target registration, pinned fuzz dependencies
- `fuzz_targets/` - one thin entry point per target; the terminal ones only call into `src/`
- `src/` - shared harness code (`lib.rs`, gate and reply stubs, invariants), `reader.rs` input decoder, the two terminal harnesses, `seeds.rs` generator and corpus replay test
- `corpus/<target>/` - committed seed inputs
- `regressions/<target>/` - saved reproducers, replayed on every run
- `artifacts/`, `target/` - local output, not committed
