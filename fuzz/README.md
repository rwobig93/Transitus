# Fuzzing

Audience: developers

The `fuzz/` directory is a cargo-fuzz project with 30 targets: two for the terminal engine, three for the RFB decoders, one for RFB screen layouts, one for RFB clipboard messages, one for the SCP wire codec, one for the `ls` reader of the SCP shell file system, six for the import parsers, seven for the SSH, Telnet and RDP protocol parsers, one for the RDP WebAuthn request guard, one for the FTP listing and reply readers, one for the update parsers, three for stored files and credential sources and two for the local API and script manifests. It is its own Cargo workspace (not a member of the root one), so `cargo xtask ci` never builds or lints it; it needs a nightly toolchain and `cargo-fuzz`

| Target | Input | Code under test | Source |
|---|---|---|---|
| `vt_parser` | 4 header bytes (gate policy and flags, rows, columns, feed chunk size) + host byte stream | `TermParser::feed`, with interleaved resize and chunked reflow | [src/vt_parser.rs](src/vt_parser.rs) |
| `grid_ops` | 3 header bytes (scrollback limits, rows, columns) + byte-coded grid, scrollback, reflow and selection operations | `Grid` and `Scrollback` directly, without the parser's clamping | [src/grid_ops.rs](src/grid_ops.rs) |
| `rfb_hextile`, `rfb_zrle`, `rfb_tight` | 3 header bytes (pixel format, width, height) + encoded payload | RFB decoders in `transitus-rfb` | [fuzz_targets/](fuzz_targets) |
| `rfb_desktop_layout` | 8 header bytes (reason, status, width, height) + ExtendedDesktopSize payload | `ExtendedDesktopSize::parse` in `transitus-rfb` (`multimonitor.rs`); every screen must end up inside the framebuffer | [fuzz_targets/](fuzz_targets) |
| `rfb_cut_text` | 1 header byte (odd: the client advertised the Extended Clipboard encoding) + a `ServerCutText` body | `CutText::read` and `ExtendedClipboardMessage::parse` in `transitus-rfb` (`pseudo/extended_clipboard.rs`): text and inflated formats stay within `MAX_CUT_TEXT_LEN`, an extended message needs the encoding, and a message that can be sent again parses back unchanged | [src/rfb_cut_text.rs](src/rfb_cut_text.rs) |
| `scp_parser` | 2 header bytes (feed chunk size, directories and limits flags, requested name) + the byte stream of an SCP peer | `C`/`D`/`E`/`T` record parser, acknowledgement decoder, download sink decoder and remote path quoting in `transitus-ssh` (`src/scp/wire/`) | [src/scp_parser.rs](src/scp_parser.rs) |
| `import_native` | arbitrary bytes, read as an export file and as a decrypted payload | `Envelope::parse` and `ImportBundle::from_payload` in `transitus-import`; never the Argon2 derivation. A decoded payload must validate | [src/import_native.rs](src/import_native.rs) |
| `import_securecrt` | one SecureCRT session `.ini` file | `SecureCrtImporter::parse`; a bundle must validate | [src/import_securecrt.rs](src/import_securecrt.rs) |
| `import_securecrt_xml` | one SecureCRT "Export Settings" XML file | `SecureCrtImporter::parse_xml`; a bundle must validate | [src/import_securecrt_xml.rs](src/import_securecrt_xml.rs) |
| `import_putty` | 1 mode byte (modulo 5) + `.reg` export, session file, `PortForwardings` value, `sshhostkeys` file or session name | `PuttyImporter` (`read`), `PortForward::parse_list`, `PuttyHostKey::parse_file` / `known_hosts_line`, `SessionName::decode` | [src/import_putty.rs](src/import_putty.rs) |
| `import_remmina` | 1 mode byte (modulo 3) + `.remmina` profile, `remmina.pref`, or a pref and a profile split by a NUL byte | `RemminaImporter::parse` (with and without password decryption), `RemminaSecret::from_pref` | [src/import_remmina.rs](src/import_remmina.rs) |
| `import_ssh_config` | 1 mode byte (modulo 2: odd gives the importer a home folder) + one OpenSSH client config | `SshConfigImporter::parse`; a bundle must validate and reading the input twice gives the same bundle. `regressions/import_ssh_config/` holds a file whose host and wildcard blocks exhaust the matching work budget | [src/import_ssh_config.rs](src/import_ssh_config.rs) |
| `ssh_known_hosts` | 1 mode byte (modulo 3) + a known_hosts file, or 2 bytes port + host name | `parse_known_hosts`, host pattern matching against a reference glob, the entry formatter the TOFU path writes with (a written name is exactly one entry for exactly that name), hashed hosts | [src/ssh_known_hosts.rs](src/ssh_known_hosts.rs) |
| `ssh_proxy` | 1 mode byte (modulo 8) + a proxy reply, or a target and credentials | HTTP CONNECT response head, SOCKS5 method / auth / CONNECT reply and SOCKS4 reply parsers; the three request builders (no injected header, NUL or unvalidated name) | [src/ssh_proxy.rs](src/ssh_proxy.rs) |
| `ssh_socks` | 1 stage byte (modulo 3) + what a local SOCKS5 client sent | `forward::socks::parse`: `Need(n)` above the input and at most 513, `Done` within the input, the incremental driver agrees with whole-input parsing | [src/ssh_socks.rs](src/ssh_socks.rs) |
| `ssh_x11` | 1 mode byte (modulo 4) + an X connection setup request, an `Xauthority` file, a `DISPLAY` value or two cookies | `x11::proto::parse_setup_request` (and `rewrite`), `parse_xauthority` / `find_cookie`, `parse_display`, `cookies_match` | [src/ssh_x11.rs](src/ssh_x11.rs) |
| `transfer_names` | a remote file name or relative path | `transfer::paths`: `sanitize_component` never yields `.` / `..`, a separator, a reserved device name or a non-idempotent result; `safe_relative_path` / `join_under` stay below the root; remote path helpers | [src/transfer_names.rs](src/transfer_names.rs) |
| `telnet_session` | a Telnet server's byte stream (first 8 bytes also chunk selectors) | `transitus_telnet::fuzz_session`: IAC parser and negotiator, chunking independence, bounded buffers and reply amplification | [src/telnet_session.rs](src/telnet_session.rs) |
| `ftp_listing` | 1 header byte (mode: `MLSD`, `LIST`, control replies or `MLST` lines; feed chunk size) + the server's bytes | `ListingParser`, `parse_mlst_line`, `parse_timestamp`, `ReplyDecoder` and the `EPSV`/`PASV`/`257`/`SIZE` reply readers in `transitus-ftp`: chunking independence, bounded lines and entries, listed names never `.`, `..` or with a separator | [src/ftp_listing.rs](src/ftp_listing.rs) |
| `update_parsers` | 1 mode byte (modulo 6) + a `Content-Range` value, a manifest, a release JSON, an archive path, a zip or a tar.gz | `transitus_update::fuzzing::run`: `parse_content_range` returns only `first <= last < size`, `Manifest::parse` accepts only bounded manifests whose tag is their version, the release JSON parser, `safe_relative_path` keeps plain components and refuses reserved top-level names, and extracting an archive writes only below its folder (inputs over 16 KiB are not extracted). No seed corpus: the unit tests in the module carry the hostile values | [crates/transitus-update/src/fuzzing.rs](../crates/transitus-update/src/fuzzing.rs) |
| `scp_ls` | 1 header byte (`ls` form: GNU, BSD escaped, plain, names only) + what the server's `ls` printed | `parse_ls`, `parse_stat` and `unescape` of the SCP shell file system in `transitus-ssh` (`src/scp/shellfs/parse.rs`): bounded lines and entries, listed names never `.`, `..`, with a separator, a control character or (where `ls` writes `?` for those) a `?`, and every acceptable name escaped like `ls -b` reads back unchanged | [src/scp_ls.rs](src/scp_ls.rs) |
| `storage_load` | 1 type byte (modulo 5) + the text of a stored file | `transitus_core::storage::fuzzing::run`: the parse and migration step of every store (session, folder, highlight and SSH profile migrations, settings): no panic, and out-of-range `schema_version` values are errors | [src/storage_load.rs](src/storage_load.rs) |
| `keepass_open` | a KDBX buffer (opened with a fixed password) | `transitus_vault_keepass::fuzzing::run`: the KDF bound check and the keepass parser on the calling thread; inputs asking for more than a few MiB or iterations of key derivation are skipped. Seeds are KDBX4 databases from [src/seeds_vault.rs](src/seeds_vault.rs) | [src/keepass_open.rs](src/keepass_open.rs) |
| `bitwarden_items` | 1 reader byte (modulo 5) + `bw get item`, `bw list items`, `bw status`, session key or search text | `transitus_vault_bitwarden::fuzzing::run`: no panic, accepted search text is trimmed, non-empty, short, free of control characters and a leading `-` | [src/bitwarden_items.rs](src/bitwarden_items.rs) |
| `script_rpc` | 1 byte (the frame limit, 1 to 4096 bytes) + what a local API client sends | `transitus_script::fuzzing::rpc_line`: the frame reader and the request parser. No line exceeds the limit, and the id to answer with is null, a string or a number | [src/script_rpc.rs](src/script_rpc.rs) |
| `script_manifest` | 1 language byte (modulo 3: `--`, `//`, `#`) + the source of a script | `transitus_script::fuzzing::manifest`: `Manifest`, `PythonManifest` and `Parameters` parse the comment blocks a script opens with: no panic | [src/script_manifest.rs](src/script_manifest.rs) |
| `rdp_smartcard_decode` | 1 mode byte + an NDR body (wrapped in an RDPDR device control IRP) or a whole RDPDR payload | `lenient_call` in `transitus-rdp` (`channels/smartcard/decode.rs`): Connect and GetStatusChange with server-controlled counts, at most 17 reader states, other IOCTLs and devices left to IronRDP | [src/rdp_smartcard_decode.rs](src/rdp_smartcard_decode.rs) |
| `rdp_webauthn_decode` | one MS-RDPEWA request as the server sends it on `WebAuthN_Channel` | `RequestGuard::screen` in `transitus-rdp` (`channels/webauthn/guard.rs`): size and nesting limits, duplicate keys, the CTAP map re-encoded from validated fields (only known keys, a 32-byte clientDataHash, a fixed point when screened again), rpId and clientDataJSON consistency. `regressions/rdp_webauthn_decode/deep_nesting` is a nested array past the size limit whose replay test fails without the size or the depth check | [src/rdp_webauthn.rs](src/rdp_webauthn.rs) |

The import targets are selected with `--target`; their seeds are copies of the `transitus-import` test fixtures (PuTTY, Remmina and OpenSSH config ones prefixed with the mode byte) plus small native envelopes and payloads. A bundle an importer returns must pass `validate()`. Their harnesses live in `src/import_*.rs` like the other targets, and `protocol_corpora_replay_cleanly` replays `corpus/import_*/` and `regressions/import_*/` on every `cargo test`. The `protocol_profiles` native seed (profiles of several protocols, default pointers, a broadcast group, bar assignments and settings) is written by the ignored test `cargo test -p transitus-import --lib -- --ignored regenerate_the_protocol_profile_fuzz_seeds`; rerun it after a bundle format change (a test in `transitus-import` fails when a committed seed no longer decodes). `import_ssh_config` runs slower than the other targets because of its matching work budget, not a loop: `regressions/import_ssh_config/wildcard_work_bound` spends the whole budget in two parses, so a run whose inputs drift towards the budget stays slow
The seven protocol targets (`ssh_known_hosts`, `ssh_proxy`, `ssh_socks`, `ssh_x11`, `transfer_names`, `telnet_session`, `rdp_smartcard_decode`), `scp_parser`, `scp_ls`, `ftp_listing`, `rdp_webauthn_decode` (the MS-RDPEWA example requests), `rfb_cut_text`, `script_rpc`, `script_manifest` (the comment headers of a few built-in and example scripts, and malformed ones) and `rfb_desktop_layout` have seeds that are the unit-test vectors of each parser laid out in the target's input format, generated by [src/seeds_protocols.rs](src/seeds_protocols.rs). The protocol harnesses assert the documented bounds of each parser (for example `Need(n)` above the input length, sanitized names never `.` or `..`) and compare the incremental and whole-input paths

## How the protocol targets reach their parsers

The fuzz crate must not depend on `transitus-ssh` (russh, pcsc, hidapi, FIDO, PKCS#11 in every sanitizer build, plus system libraries) or `transitus-rdp` (connector, TLS, session). `scp_parser` already compiled a self-contained module by `#[path]`; the protocol targets do the same, under the module names the owning crate uses, so the files build unmodified. Every choice is in [src/lib.rs](src/lib.rs) and the small wrapper files next to it

| Target | Parser source compiled in by `#[path]` | What it needs beyond std |
|---|---|---|
| `ssh_known_hosts` | `transitus-ssh/src/known_hosts.rs` | `russh` (key types), `hmac`, `sha1`, `base64ct`, `transitus-core` |
| `ssh_proxy` | `transitus-ssh/src/proxy.rs` and `credentials.rs` | `tokio`, `transitus-core`, `transitus-vault`, `zeroize`; a `BoxFuture` alias in `lib.rs` |
| `ssh_socks` | `transitus-ssh/src/forward/socks.rs` | `tokio`, `transitus-core` ([src/forward.rs](src/forward.rs)) |
| `ssh_x11` | `transitus-ssh/src/x11/{proto,display,error}.rs` | `tokio`, `zeroize` ([src/x11.rs](src/x11.rs)); `X11Error` lives in its own file so the russh forwarder in `x11.rs` stays out |
| `transfer_names` | `transitus-ssh/src/transfer/paths.rs` | `thiserror` only ([src/transfer.rs](src/transfer.rs)) |
| `ftp_listing` | `transitus-ftp/src/listing.rs` and `reply.rs` | nothing (std only, kept so by their `listing_sources_are_self_contained` test) |
| `scp_ls` | `transitus-ssh/src/scp/shellfs/parse.rs` | nothing (std only, kept so by its `parse_sources_are_self_contained` test) |
| `telnet_session` | none: depends on `transitus-telnet` directly (tokio, tokio-util, core, proto) | |
| `script_rpc`, `script_manifest` | none: depend on `transitus-script` with its `fuzzing` feature, since their parsers use much of the crate | Luau and QuickJS, which every build of the fuzz crate compiles |
| `rdp_smartcard_decode` | `transitus-rdp/src/channels/smartcard/decode.rs` | `ironrdp-core`, `ironrdp-pdu`, `ironrdp-rdpdr`; two constants copied in [src/rdp_smartcard.rs](src/rdp_smartcard.rs), checked by the `constants_match_transitus_rdp` test |
| `rdp_webauthn_decode` | `transitus-rdp/src/channels/webauthn/guard.rs` | `ironrdp-rdpewa` (its `pdu` codec; pulls `ironrdp-core`, `ironrdp-pdu`, `ironrdp-dvc`, `ironrdp-svc`) and `sha2` ([src/rdp_webauthn.rs](src/rdp_webauthn.rs)); kept so by the `guard_source_is_self_contained` test in transitus-rdp |

Consequences: `russh` is in the fuzz graph (without its client, FIDO or smart card siblings); a parser file that starts importing another `crate::` module of its crate stops compiling here, which is the signal to add that module to `lib.rs` or to move the parser into a self-contained file; the unit tests of the compiled-in files also run under `cargo test --manifest-path fuzz/Cargo.toml --lib` (their dev-dependencies are in `Cargo.toml`)

The terminal harnesses assert structural invariants after every step (cursor and scroll region in bounds, history within its limits, every stored row re-wrapped to the current width), so a failed assertion counts as a crash. `grid_ops` keeps its throughput up by charging every operation, resizes and reflows of the history included, against a per-input work budget and skipping what the budget cannot pay for, by decoding at most 256 operations, by limiting windows to 16384 cells and by running the row-by-row consistency check every 16th operation. A panic is a defect in the code under test: fix it there and never catch it in a harness

## Quickstart

Prerequisites: a nightly toolchain and cargo-fuzz

```bash
rustup toolchain install nightly-2026-11-05 --profile minimal
cargo install --locked cargo-fuzz --version 0.13.2
```

Run both terminal targets for one minute each, from the repository root

```bash
cargo xtask fuzz --toolchain nightly-2026-11-05 --seconds 60
```

A clean run ends with `all targets ran without findings`. Pick other targets with `--target`, for example `--target rfb_zrle --seconds 30`; all flags are listed by `cargo xtask fuzz --help`

The targets run on Linux; on a Windows host run them in the CI image or a Rust container (Git Bash needs `MSYS_NO_PATHCONV=1`), keeping `target/` on a named volume

```bash
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W):/src" -v transitus-fuzz-target:/target \
  -e CARGO_TARGET_DIR=/target -w /src public.ecr.aws/docker/library/rust:1.99.1-bookworm bash -c \
  "rustup toolchain install nightly-2026-11-05 --profile minimal && \
   cargo install --locked cargo-fuzz --version 0.13.2 && \
   cargo run --locked -p xtask --target-dir /target/xtask -- fuzz --toolchain nightly-2026-11-05 --seconds 60"
```

`scripts/fuzz-docker.sh` wraps that command (with the cargo and rustup homes on the named volumes `transitus-fuzz-cargo` and `transitus-fuzz-rustup`): `scripts/fuzz-docker.sh run --target ssh_proxy --seconds 300`, `check` (builds every target without fuzzing), `test` (unit tests and corpus replay) and `seeds`. The target volume is named `transitus-fuzz-target-<checksum of the checkout path>` so a second checkout or a `git archive` copy never reuses another tree's build output (set `FUZZ_TARGET_VOLUME` to override it). `replay <target> <file...>` runs each file separately, prints PASS or FAIL per file and exits non-zero if any failed or timed out (`FUZZ_REPLAY_TIMEOUT`, default 60 seconds)

## How a run works

- `xtask fuzz` passes three corpus directories to libFuzzer: the work corpus (`$CARGO_TARGET_DIR/fuzz-corpus/<target>`, where new inputs are written), the committed seeds in `corpus/<target>/` (never modified) and `regressions/<target>/` when it exists
- Limits per input: 10 s timeout, 2048 MiB resident memory, 128 KiB input length. One scheduled CI job, `fuzz:scheduled`, runs every target for 80 s each (30 targets, job timeout 60 minutes); its tuning knobs and the list of targets to keep in step with `fuzz/Cargo.toml` are described in [ci/fuzz.yml](../ci/fuzz.yml)
- A crash, timeout or memory-limit hit writes the reproducer to `artifacts/<target>/` (ignored by git) and fails the run

## Triage a finding

1. Replay it with `cargo +nightly-2026-11-05 fuzz run vt_parser artifacts/vt_parser/<file>` and set `RUST_BACKTRACE=1` for the location
2. Shrink it with `cargo +nightly-2026-11-05 fuzz tmin vt_parser artifacts/vt_parser/<file>`
3. Fix the code under test, then save the shrunk input as `regressions/<target>/<short_name>` so every later run replays it

The regression directory is replayed by `cargo test --manifest-path fuzz/Cargo.toml --lib`, next to the whole seed corpus

## Slow inputs

A slow unit is a short input that asks for far more work than its length. The parser charges that work per `feed` call ([crates/transitus-term/src/work.rs](../crates/transitus-term/src/work.rs)), which keeps one call under a frame in the app but cannot lower the total: `vt_parser` feeds a whole input, so what the app does in bounded steps still costs the full amount here. Only work the parser repeats needlessly can be removed in `transitus-term`; `cargo fuzz tmin` cannot shrink a slow unit (nothing fails), so a reproducer is the shortest flood that is still slow before the fix. The fuzzer's sanitizer build is 15 to 25 times slower than a release build

Needless repeated work is removed where the fuzzer found it: REP in insert mode shifts the row once and overwrites, and scrolls and line edits that blank rows with a background colour reuse the row instead of allocating a new one. [regressions/vt_parser/rep_insert_mode_wide_row](regressions/vt_parser/rep_insert_mode_wide_row) is a REP flood of 600 repeats on a wide row; the `rep_in_insert_mode_*` and `rep_insert_flood_*` tests in `parser.rs` pin its work and its time

What is left is linear in the window: one sequence repeated for 128 KiB on a window of 4096 rows (rows byte 253 or more, 4 columns, so 16384 cells) touches every row per sequence, which takes 15 to over 60 s in the sanitizer build for DECALN (`1b 23 38`), ED, scroll up (`CSI 9999 S`), RIS and the alternate screen switch (`CSI ? 1049 h` and `l`). The harness charges the parser work: `vt_parser` adds `feed_work()` after every `feed` call and stops feeding once `MAX_TOTAL_WORK` (2 million units, a few seconds sanitized) is spent, then still runs the final reflow, invariants and probe, so these floods end under the timeout. [regressions/vt_parser/decaln_flood_tall_window](regressions/vt_parser/decaln_flood_tall_window) is the DECALN flood (128 KiB on a 4096 x 4 window, 0.4 s in a debug build) and the `a_decaln_flood_on_a_tall_window_stops_at_the_work_cap` test pins the cap. `grid_ops` has its own smaller budget

## Seeds

The `vt_parser` and `grid_ops` seeds are generated, not hand-edited: [src/seeds.rs](src/seeds.rs) copies the byte scripts from `crates/transitus-term/tests/conformance.rs` (malformed input, gate-routing sequences, vttest-style scripts), adds escape-injection payloads modelled on the 2023 terminal escape-sequence CVE class, and builds grid edge cases (zero and one column, wide clusters, huge scrollback, resize mid-reflow). Regenerate after changing an input layout

```bash
cargo test --manifest-path fuzz/Cargo.toml --lib -- --ignored write_seeds
```

The `scp_parser` seeds (well-formed transfers, the CVE-2019-6111 / CVE-2018-20685 / newline / escape name attacks, size and count limit hits, acknowledgements and quoted paths) come from the same generator. `scp_parser` is not in the default target list of `cargo xtask fuzz` (the protocol job schedules it); select it with `--target scp_parser`. It compiles only the self-contained `crates/transitus-ssh/src/scp/wire/` module into the fuzz crate (by `#[path]`), not the SSH stack

The seeds of the protocol targets come from [src/seeds_protocols.rs](src/seeds_protocols.rs); regenerate them with `scripts/fuzz-docker.sh seeds` (or `cargo test --manifest-path fuzz/Cargo.toml --lib -- --ignored write_protocol_seeds`). The `protocol_corpora_replay_cleanly` test replays them and `regressions/<target>/` through the harnesses

The RFB seeds in `corpus/rfb_*` come from the ignored `write_fuzz_seeds` tests in `crates/transitus-rfb`

## Layout

- `Cargo.toml`, `Cargo.lock` - fuzz workspace root, target registration, pinned fuzz dependencies
- `fuzz_targets/` - one thin entry point per target; the terminal ones only call into `src/`
- `src/` - shared harness code (`lib.rs`, gate and reply stubs, invariants), `reader.rs` input decoder, the two terminal harnesses, `seeds.rs` generator and corpus replay test; one harness per protocol target (`ssh_*.rs`, `transfer_names.rs`, `telnet_session.rs`, `rdp_smartcard_decode.rs`, `rdp_webauthn.rs`, `import_*.rs`), `seeds_protocols.rs`, and the wrapper files (`forward.rs`, `transfer.rs`, `x11.rs`, `rdp_smartcard.rs`) that compile the owning crates' parser sources in by path
- `corpus/<target>/` - committed seed inputs
- `regressions/<target>/` - saved reproducers, replayed on every run
- `artifacts/`, `target/` - local output, not committed
