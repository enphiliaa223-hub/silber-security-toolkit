# SILBER Security Toolkit (`v0.1.0` Alpha)

```text
 ███████╗██╗██╗     ██████╗ ███████╗██████╗
 ██╔════╝██║██║     ██╔══██╗██╔════╝██╔══██╗
 ███████╗██║██║     ██████╔╝█████╗  ██████╔╝
 ╚════██║██║██║     ██╔══██╗██╔══╝  ██╔══██╗
 ███████║██║███████╗██████╔╝███████╗██║  ██║
 ╚══════╝╚═╝╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═╝

 SECURITY TOOLKIT
 OPEN SOURCE CYBERSECURITY ENVIRONMENT
```

**SILBER** is an open-source, cross-platform, defensive cybersecurity toolkit and interactive terminal environment written in Rust.

> **Alpha Notice (`0.1.0-alpha`):** **System Security**, **Web Security**, and **Network Security** are implemented (`Ready`). **Information Gathering** is `Partial`; **Vulnerability Assessment** and **Security Learning Lab** remain `PendingImplementation`. Use only on systems and targets you own or are explicitly authorized to assess.

---

## Implemented Features (Alpha)

### 1. System Security (`Ready`)
- **Platform & Host Info** (`silber system info`): OS, architecture, platform detection (including Android Termux), and hostname.
- **File Integrity Hashing** (`silber system hash <file> [--expected <sha256>]`): Streaming SHA-256 computation and baseline verification.
- **Metadata Inspection** (`silber system inspect <file>`): Read-only file metadata and permissions without reading file contents.
- **Baseline Security Audit** (`silber system audit`): Read-only host checks (PATH safety, environment variable hygiene, sensitive file permissions) with explicit `Passed`, `Issue`, and `NotEvaluated` outcomes.

### 2. Web Security (`Ready`)
- **Bounded HTTP(S) Inspection** (`silber web scan <url> [--port <port>] [--json]`): Read-only `GET` inspection of explicit `http://` or `https://` targets.
- **Security Headers**: Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Server` / `X-Powered-By` exposure.
- **TLS Certificate Inspection**: Captures and parses X.509 certificates, validity windows, expiry, and SANs without bypassing verification.
- **Cookie Attributes**: Inspects `Secure`, `HttpOnly`, and `SameSite` flags while discarding cookie values.
- **Redirect & Downgrade Checks**: Bounded redirect following (max 5 hops, 45s total scan budget), loop detection, and HTTPS-to-HTTP downgrade detection.

### 3. Network Security (`Ready`)
- **Bounded DNS & TCP Diagnostics** (`silber network check <host> [--ports 22,80,443] [--json]`): Resolves explicit hostnames/IPs (including bracketed IPv6) and checks up to 16 explicit TCP ports within a 15s budget.
- **Exposure Findings**: Evaluates DNS resolution, loopback vs non-loopback scope, cleartext service exposure (`21, 23, 80, 8080`), and remote administration exposure (`22, 3389, 5900`).

### 4. Interactive Terminal UI (`silber tui`)
- Black, red, and white theme with responsive compact layout for narrow terminals (including Android Termux).
- Keyboard navigation (`Up`/`Down`/`j`/`k`, `0-8` quick select, `Esc`/`q` exit).
- **Beginner / Intermediate / Advanced** detail modes (`m` or `Tab` in TUI, `--mode` in CLI).
- Live spinner animation during background System and Web scans.
- Works completely standalone without the optional web dashboard.

### Roadmap Modules
- Information Gathering (`Partial`) - passive DNS/IP implementation exists; CLI and TUI integration remain incomplete.
- Vulnerability Assessment (`PendingImplementation`) - no defensive findings implementation is present.
- Security Learning Lab (`PendingImplementation`) - static lesson content is not a complete learning platform.

---

## Installation & Build Instructions

### Prerequisites
- [Rust toolchain](https://rustup.rs/) (stable, Rust 2021 edition)

### Build from Source (All Platforms)
```bash
cargo build --release --workspace
```
The `silber` binary will be at `target/release/silber` (or `target\release\silber.exe` on Windows).

### Platform-Specific Notes

#### Windows x86_64
- Install Visual Studio Build Tools (C++ workload) + Rust (`rustup`).
- Run `cargo build --release -p silber-cli`.

#### Android Termux
```bash
pkg update && pkg install rust clang pkg-config openssl
cargo build --release -p silber-cli
```

#### Linux (Debian/Ubuntu)
```bash
sudo apt-get update && sudo apt-get install -y build-essential pkg-config
cargo build --release -p silber-cli
```

#### macOS
```bash
xcode-select --install
cargo build --release -p silber-cli
```

---

## Usage Examples

```bash
# Show platform info and module readiness
silber status

# Launch interactive TUI
silber tui

# System Security
silber system info
silber system audit
silber system hash ./README.md
silber system inspect ./Cargo.toml

# Web Security (explicit authorized target only)
silber web scan https://example.com
silber web scan https://example.com --json
# Network Security (explicit authorized host only)
silber network check 127.0.0.1 --ports 80,443
silber network check localhost --json
```

---

## Platform Verification Status

| Platform | Verification Type | Status |
| --- | --- | --- |
| Windows x86_64 | Runtime (`cargo fmt`, `check`, `test` 56/56, `clippy`) | **Verified** |
| Linux | Runtime | Outstanding (CI configured) |
| macOS | Runtime | Outstanding (CI configured) |
| Android Termux | Compile-only (Phase 2A) / Phase 2B pending | Outstanding |

---

## Known Limitations (Alpha)
- Only `System Security`, `Web Security`, and `Network Security` are implemented; remaining modules return `NotImplemented`.
- Windows `system audit` has `Partial` coverage for POSIX-only permission checks.
- TUI `Reports & History` browser is deferred to post-Alpha; use `silber web scan <url> --json` for structured output.

---

## License
Licensed under the MIT License (see `LICENSE`).
