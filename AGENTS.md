# ForensicDB Viewer — Repository AGENTS.md

## 1. Project Overview & Planning Reference

- **Project**: ForensicDB Viewer — a local, read-only, extensible forensic database viewer (open-source, `MIT OR Apache-2.0` for the main repository).
- **Master Plan**: See [`docs/plan-v2.1.md`](docs/plan-v2.1.md) for architecture, requirements, milestones, and compliance rules.
- **Current Stage**: Plan v2.1 finalized. Next milestone is **M0 (Contracts & 5 Technical Spikes)**.

## 2. Non-Negotiable Red Lines

1. **Read-Only & Evidence Intake Model**:
   - Never open or modify original evidence files directly for parsing or plugin execution.
   - Always register file metadata/SHA-256 and copy the main database together with `-wal`, `-shm`, and `-journal` into the isolated working-copy directory before opening (unless the user explicitly selects zero-copy `immutable=1` mode).
   - Apply defensive SQLite settings (`SQLITE_OPEN_READONLY`, `PRAGMA query_only=ON`, `PRAGMA trusted_schema=OFF`, `SQLITE_DBCONFIG_DEFENSIVE=1`, disabled `load_extension`, read-only authorizer, progress handler).
2. **License Isolation**:
   - The main repository (`Cargo.toml` and `package.json`) **must only** use permissive dependencies (`MIT`, `Apache-2.0`, `BSD`, `Zlib`, `Unlicense`, etc.) and **must never** depend on `GPL`, `LGPL`, or `AGPL` crates/libraries.
   - Copyleft format plugins (`libesedb`/LGPL, Berkeley DB/AGPL) and key-derivation helper plugins belong in separate repositories and communicate only via JSON-RPC over stdio.
   - Enforce dependency rules in CI via `cargo-deny` and `license-checker`.
3. **Open-Source Hygiene & Privacy**:
   - Never hardcode personal local drive letters or machine paths (e.g. `C:\Users\...`, `K:\...`) in source code, scripts, or docs.
   - Never commit real case files, competition evidence, keys, or personal paths; `tests/fixtures/` may only contain script-generated synthetic fixtures.

## 3. Architecture & UI Boundaries

- **Core Library (`core-service`)**: Pure Rust library exposing a stable `Service` trait. DTOs must be natively JSON-serializable for both UI and CLI consumption.
- **UI (`ui/`)**: Tauri 2 + TypeScript + React + Vite, communicating with `core-service` primarily via Tauri IPC (`commands` + binary `Channel`), with an optional HTTP adapter. UI must not contain format parsing or SQL generation logic.
- **CLI (`cli/`)**: Shares `core-service`; starts as a minimal debug CLI in M1 and evolves into a non-interactive, `--json` Agent-friendly CLI in v0.2/v0.3.
- **Localization**: First release is Chinese-first, with all UI strings extracted to `ui/locales/zh-CN.json` (no hardcoded UI copy inside components).
