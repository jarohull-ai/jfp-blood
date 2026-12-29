# jfp-blood

[![CI](https://github.com/jarohull-ai/jfp-blood/actions/workflows/ci.yml/badge.svg)](https://github.com/jarohull-ai/jfp-blood/actions/workflows/ci.yml)
[![Blood](https://img.shields.io/badge/Blood-v0.0.26-c41e3a?style=flat-square)](https://github.com/anomalyco/blood)
[![Rust](https://img.shields.io/badge/Rust-openat2%20%2B%20Ed25519-dea584?style=flat-square&logo=rust&logoColor=white)](rust-sink/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-experimental%20pre--alpha-orange?style=flat-square)](#the-story-why-this-exists)

**Capability-gated AI agent governance, signed perception atoms, and `openat2`-confined filesystem access — built as a live experiment in the [Blood](https://github.com/anomalyco/blood) programming language with a trusted Rust core.**

> **Experimental / Pre-alpha:** Blood itself is early pre-alpha (`v0.0.26`) with no backward compatibility before 1.0. This repository is a working, tested architecture experiment — not a drop-in production security product.

---

## The Story: Why This Exists

Over the holidays, I spent a few days watching **Blood** evolve at an astonishing pace — 50+ commits a day, a self-hosting compiler with typed effects (`needs` / `provide`), zero-lifetime ownership checks, and built-in model checking (`pkg/verify`).

It immediately struck me as an attempt to modernize systems programming for the AI-agent era. Instead of forking the compiler (which would turn into rebase hell at that velocity), I wanted to test a concrete question:

> **What happens if you pair Blood's compile-time typed effects and `caps: []` with JFP's runtime governance (signed time-bounded leases, tamper-evident hash-chain audit logs, and pixel-free perception atoms) — while keeping the hard cryptography and kernel confinement in Rust?**

This repository is the result of that experiment — including the real bugs we caught along the way:
1. We started with a pure Blood `jfp` core (`caps: []`) and model-checked the authorization gate with `pkg/verify` + mutation gates (`verify.breaks`).
2. When we moved from `MemFs` to a **real filesystem test**, our symlink-escape test immediately caught a real vulnerability: syntactic path prefix checking alone let a symlink inside `/work` read a file outside `/work`.
3. We fixed it in Blood with canonical path resolution + `O_NOFOLLOW` (`std.sys.Fs.read_regular_bounded_nofollow`) and a hard no-symlink policy — and then went one step further by moving filesystem confinement into the external **Rust daemon** using Linux **`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`** + `fstat` (with a portable POSIX `openat` segment-walk fallback) to close intermediate-directory TOCTOU races completely.
4. Finally, we wired `jfp_sensor` directly to the real JSON + Ed25519 wire protocol of [JFP-Sensor-Interface](https://github.com/jarohull-ai/JFP-Sensor-Interface) (`/tmp/jfp-sensor.sock`) with zero float re-serialization drift, covering all 13 hand/motion/vision labels.

---

## Architecture

```text
┌──────────────────────────────┐        ┌───────────────────────────────────────────┐
│  JFP-Sensor-Interface (Rust) │        │  jfp-audit-daemon (Rust, trusted core)    │
│  /tmp/jfp-sensor.sock        │        │  - ed25519-dalek (verify_strict)          │
│  Camera -> Ed25519 atoms     │        │  - O_APPEND + fsync SHA-256 hash chain    │
│  (NEVER raw pixels)          │        │  - openat2(RESOLVE_BENEATH|NO_SYMLINKS)   │
└──────────────┬───────────────┘        │  - pinned root dirfd + fstat regular file │
               │ JSON + raw canonical   └─────────────────────▲─────────────────────┘
               │ [ts, payload, meta]                          │ Unix socket (0600)
               ▼                                              │ FS_READ / FS_WRITE / VERIFY / APPEND
┌─────────────────────────────────────────────────────────────┴─────────────────────┐
│  jfp_ipc (Blood host bridge: UnixSensorSource, UnixCrypto, UnixAuditSink, DaemonFs)│
└──────────────┬──────────────────────────────────────────────▲─────────────────────┘
               │ VerifiedAtom (priv constructor)              │ jfp.Fs (zero std.sys.Fs)
               ▼                                              │
┌─────────────────────────────────────────────────────────────┴─────────────────────┐
│  agent_demo (Blood, caps: [])                                                     │
│  needs { jfp_sensor.Sensor, jfp.Fs }                                              │
│  - Physically has NO std.sys.Fs, NO std.sys.Net, NO camera, NO pixels             │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### Packages

| Package | `caps` | Purpose |
|---|---|---|
| [`jfp/`](jfp/) | `caps: []` | Pure JFP core: typed `Action`, `Scope`, signed `Lease`, `Receipt`, `Verdict`, `Gate.Live`, canonical + `O_NOFOLLOW` `Fs.OverStd`, `pkg/verify` model check & mutation gates. |
| [`jfp_sensor/`](jfp_sensor/) | `caps: []` | Pure perception atom verifier: all 13 `JFP-Sensor-Interface` gestures/labels, zero-drift `std.json.Cursor.raw()` wire parser, `VerifiedAtom` with `priv` constructor, batch fail-closed semantics, `pkg/verify` proof & mutation gates. |
| [`agent_demo/`](agent_demo/) | `caps: []` | Minimal privacy-by-design agent (`read_workspace_note`, `react_to_wave`) declaring only `needs { jfp_sensor.Sensor, jfp.Fs }`. |
| [`jfp_ipc/`](jfp_ipc/) | `[.Clock, .Env, .Fs, .Net, .Stdio]` | Thin Unix-socket bridge: `UnixSensorSource` (`/tmp/jfp-sensor.sock`), `UnixCrypto`, `UnixAuditSink`, and `DaemonFs` (uses `std.sys.Net.close_quiet` — zero `std.sys.Fs`). |
| [`rust-sink/`](rust-sink/) | Rust binary | Trusted out-of-process daemon (`jfp-audit-daemon`): audited `ed25519-dalek` + `sha2`, `O_APPEND`/`fsync` hash-chain log, `verify-log`, and `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` + `openat` walk fallback. |

---

## Security Boundaries & Honest Limitations

- **Why Rust stays the security core:** Blood's `std.crypto` is unaudited pre-alpha, and `std.sys.Fs.read_regular_bounded_nofollow` only applies `O_NOFOLLOW` to the final path component (not intermediate directories). Moving Ed25519 verification, `O_APPEND`/`fsync` audit persistence, and `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` into `rust-sink` keeps the trust boundary out of the agent process.
- **`caps: []` semantics in Blood:** Declaring `caps: []` blocks a package from providing host layers like `std.sys.SystemFs` itself, but does not stop a caller from passing `std.sys.Fs` if the function asks for it. That is why `agent_demo` only requests narrow `jfp.*` services, never `std.sys.Fs`.
- **Hard no-symlink policy:** Both `jfp.Fs.OverStd` and `rust-sink` reject **all** symlinks — even an internal symlink inside the allowed workspace directory pointing to another file inside the same directory.
- **No proprietary VIKI code:** This repository contains only the open JFP Blood SDK, wire parser, and reference Rust daemon. Camera/ONNX pipelines live in [JFP-Sensor-Interface](https://github.com/jarohull-ai/JFP-Sensor-Interface).

---

## Quick Start

### Prerequisites
- **Blood `v0.0.26`** (`clang` 16+ and `lld` for native tests)
- **Rust / Cargo** (for `rust-sink`)

### 1. Run the Rust `openat2` & TOCTOU tests (real filesystem)
```sh
cd rust-sink
cargo test
cargo build --release
```

### 2. Run Blood check, lint, and native tests
```sh
blood pkg lock
blood check jfp/ jfp_sensor/ agent_demo/ jfp_ipc/
blood lint  jfp/ jfp_sensor/ agent_demo/ jfp_ipc/
blood test  jfp/ jfp_sensor/ agent_demo/ jfp_ipc/
```

---

## License

MIT License — Copyright (c) 2026 Jarosław Kuchta. See [LICENSE](LICENSE).
