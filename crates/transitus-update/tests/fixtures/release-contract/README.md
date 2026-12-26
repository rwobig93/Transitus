# Release manifest contract fixtures

TEST ONLY. Nothing here is embedded in a build. The `test-*.pub` keys are throwaway minisign
public keys whose secret keys were deleted right after signing; they are unrelated to
`packaging/keys/` (the real release keys). Never copy them there.

## What these are

- `release-manifest-1.2.3.json`, `release-manifest-1.2.2.json` - written by the real
  `xtask release-manifest` from a seeded dist directory (each asset's content is its own file
  name, commit `0123456789abcdef0123456789abcdef01234567`). `xtask` has a test
  (`client_contract_tests` in `xtask/src/commands/release_manifest.rs`) that rebuilds both and
  asserts they equal these files byte for byte. They carry no `release_notes`, so they are
  exactly what a builder without `--notes-file` writes (and what releases before the field
  existed published).
- `release-manifest-1.2.4.json` - the same, built with `--notes-file` and
  `--markdown-notes-file` from seeded release notes (`write_markdown_seed` and `MARKDOWN_SEED`
  for the Markdown, `write_notes_seed` in the script, `NOTES_SEED` in the xtask test: CRLF lines, surrounding
  blank space, a non-ASCII character, a BEL control character, a tab, quotes and backslashes).
  The `release_notes` field holds them after cleaning (LF only, BEL removed, trimmed). The
  client tests check it verifies, yields exactly those notes, and that one changed byte of the
  notes fails the signature. The Markdown in `release_notes_markdown` is checked the same way,
  and the manifest still parses with only the fields releases up to 1.8.0 know.
- `*.minisig` - made by the real `minisign` 0.11 CLI (Debian bookworm), trusted comment
  `timestamp:1700000000 file:release-manifest.json tag:v<version>`:
  - `*.primary.minisig` - key `test-primary` (1.2.3, 1.2.2 and 1.2.4)
  - `*.next.minisig` - key `test-next`
  - `*.rogue.minisig` - key `test-rogue`, which the client does not trust
  - `*.legacy.minisig` - `test-primary` with `minisign -S -l` (legacy whole-message mode)
- `transitus-update` tests (`src/verify/contract_tests.rs`) verify, parse, rollback-check and
  asset-check these exact bytes through the production code path.

A change to a field, kind name or the schema version on either side fails one of the two test
sets. Regenerating the fixtures after an intended change makes the xtask test pass again but
then fails the client tests until the client is updated too.

## Regenerating

```sh
scripts/release/regenerate-contract-fixtures.sh
```

It runs `xtask release-manifest` on the seeded dist directories, then, per key and version:

```sh
minisign -G -W -f -p test-<role>.pub -s <scratch>/<role>.key
minisign -S -s <scratch>/<role>.key -m release-manifest-<v>.json \
    -t "timestamp:1700000000 file:release-manifest.json tag:v<v>" \
    -x release-manifest-<v>.json.<role>.minisig
minisign -S -l ...    # the legacy signature
```

minisign runs in a `public.ecr.aws/docker/library/debian:bookworm-slim` container when it is not on `PATH`. Fresh keys are
generated every time, so every `.pub` and `.minisig` changes together.
