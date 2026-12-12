# Changelog — Harbor (OpenPak Switch emulator, based on Eden)

Only OpenPak's changes are listed; everything else is upstream Eden. `git log` stays the
source of truth. Tags are `vX.Y.Z`; rc tags never build.

## v0.3.12 — 2026-12-12

- CI/packaging: added portable Linux aarch64 (`.tar.zst`), Windows x86_64 & arm64 (`.zip`), and macOS arm64 (`.dmg`) release and nightly builds with Harbor icons/branding, dependency audits, SHA-256 checksums, and build manifests (`openpak/prds#199`)

## v0.3.8 — 2026-11-29

- fsp save transfer: `ArchiveWriter::SetAad` now invalidates any cached meta chunk ciphertext so real firmware `olsc` (which reads chunk 0 during its progress-size pass before calling `SetExportInitialDataAad`) uploads meta bytes whose CMAC matches `GetInitialDataMac` (`openpak/prds#178`); added regression check and `GetDatagramStats` stub in `harbor-openpak-check`

## v0.3.7 — 2026-11-05

- Test harness: `OPENPAK_DUMP_STRINGS` (with `threads`) scans a guest program's memory for text, UTF-16 or ASCII, to read
  exception messages and stack traces a Unity title never logs; `run-desktop.sh` passes it and `OPENPAK_DUMP_SCAN` on

## v0.3.6 — 2026-11-05

- fsp: ISaveDataDivisionExporter::SuspendExport and ISaveDataTransferManagerVersion2 CancelSuspendingImport answer success (olsc no longer raises 2511-8191 over HOME)

## v0.3.5 — 2026-11-04

- Account: authorization request shared with the title, Nintendo Account fingerprint, open
  context returns the application manager
- nsd/set: NAS service settings answered empty and logged; nim told to skip application
  authentication on shop access
- OpenPak connect retried on a fresh socket, also for timeouts; brightness persists

## v0.3.4 — 2026-11-03

- Account id_token and LoadOpenContext fixes

## v0.3.3 — 2026-11-02

- HOME-menu emulator on real firmware modules; OpenPak network profile and sign-in
