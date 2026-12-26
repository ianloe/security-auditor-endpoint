# Footprint Report

Measured on `aarch64-apple-darwin` (macOS, `rustc 1.101.0`, `[profile.release]` with `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`):

| Metric | Target | Measured (`aarch64-apple-darwin`) | Status |
| :--- | :--- | :--- | :--- |
| **Single Binary Size** | `< 15 MB` | **4.3 MB** (`4,479,216` bytes) | Pass |
| **Idle Memory (`status`)** | `< 30 MB` | **6.62 MiB** max RSS (`3.63 MiB` peak footprint) | Pass |
| **Scan Peak Footprint (`show-data`, 903 pkgs)** | `< 30 MB` | **3.73 MiB** agent peak footprint | Pass |
| **Average CPU (hourly scan)** | `< 1%` | **0.047%** (`0.96s` user + `0.75s` sys per 3600s) | Pass |
| **Runtime Dependencies** | `0` | `0` (pure Rust + OS system libraries only) | Pass |

Linux (`x86_64`, `aarch64`) and Windows (`x86_64`, `aarch64`) release footprints are verified in CI and VM acceptance runs.
