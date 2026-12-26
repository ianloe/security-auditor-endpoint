# Security Auditor Endpoint Agent

Lightweight, read-only endpoint posture agent for **Linux**, **macOS**, and **Windows** (`x86_64` and `ARM64`), written in Rust and reporting to [Internal Security Auditor](https://github.com/ianloe/security-auditor) (FastAPI orchestrator + DefectDojo).

## Safety & Design Guarantees

- **Strictly read-only**: Never modifies system settings and never auto-remediates.
- **No remote execution**: No remote shell, arbitrary command, script, or plugin execution. The server can only toggle compiled-in collectors.
- **Outbound-only**: Zero listening ports; polls over mutual TLS (`rustls`) with internal CA pinning.
- **Minimal data collection**: Never collects file contents, passwords, private keys, browser history, keystrokes, screenshots, or personal documents.
- **No shell invocation**: All OS tools are invoked by absolute path with fixed argument arrays and a cleared environment.
- **Memory safety**: `#![forbid(unsafe_code)]` across core, CLI, and collectors (any unavoidable platform FFI is isolated and documented).
- **Fail-safe posture**: Any collector error or missing privilege reports `Unknown`, never `Pass`.

## Architecture

- `agent/crates/agent-core` — Versioned JSON-schema-validated protocol, Ed25519 signing/verification, `rcgen` CSR/keypair generation, `rustls` mTLS client, `zstd` compression, bounded FIFO offline queue with jittered backoff, and battery-aware scheduler.
- `agent/crates/agent-collectors` — `Collector` and `InventoryCollector` implementations with platform-independent parsers for unit testing and fuzzing.
- `agent/crates/agent-cli` — Single `sec-audit-agent` binary (`enrol`, `status`, `scan`, `show-data`, `uninstall`).
- `server/` — FastAPI router for single-use token enrolment, certificate rotation/revocation, bounded `zstd` ingestion, DefectDojo Generic Findings Import adapter, and stale-aware agent health dashboard.
- `packaging/` — `systemd` unit + `.deb`/`.rpm` (`nfpm`), Windows `.msi` (WiX), and macOS `launchd`/`.pkg` definitions.

## Quick Start

### Run Rust Tests & Security Checks
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo audit
```

### Run FastAPI Server Tests
```bash
cd server
uv run --extra dev pytest -v
```

### CLI Usage
```bash
# Inspect exact JSON payload before sending anything
sec-audit-agent show-data

# Enrol with a single-use token
sec-audit-agent enrol --server-url https://auditor.internal --token <TOKEN> --ca-cert /path/to/ca.pem

# Run a read-only scan and submit signed report
sec-audit-agent scan

# Check local status or cleanly remove local state
sec-audit-agent status
sec-audit-agent uninstall
```

## Licence

See [LICENSE](LICENSE).
