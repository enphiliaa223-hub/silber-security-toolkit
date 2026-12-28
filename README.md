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

> **Alpha Notice (`0.1.0-alpha`):** **System Security**, **Web Security**, **Network Security**, **Information Gathering**, and **Vulnerability Assessment** are implemented (`Ready`). **Security Learning Lab** remains `PendingImplementation`. Use only on systems and targets you own or are explicitly authorized to assess.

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

### 4. Information Gathering (`Ready`)
- **DNS Records** (`silber gather <domain-or-ip> [--records A,AAAA,MX,NS,TXT,CNAME] [--json]`): Queries selected A, AAAA, MX, NS, TXT, and CNAME records through the host's configured resolver.
- **Bounded and explicit outcomes**: At most six record queries run concurrently, each with a 3-second timeout and up to 32 returned records. Empty answers, NXDOMAIN, SERVFAIL, timeout, and resolver failures are represented separately.
- **IP Classification**: Classifies IPv4/IPv6 family and basic address scope without claiming geolocation, ownership, or reputation.

### 5. Vulnerability Assessment (`Ready`)
- **Profiles** (`silber assess <target> --profile web|network`, `silber assess --profile system`): Reuses the implemented read-only Web, System, and bounded Network checks; findings retain stable IDs, severity, confidence, evidence, target/module, and remediation.
- **Bounded Web checks**: Assesses HTTP and HTTPS at the origin root, including certificate/hostname trust verification, response headers, cookie attributes, and in-scope redirects. Each probe has a five-second request timeout, a one-redirect cap, and a 64 KiB body read limit; redirects outside the target host/allowed ports are not followed.
- **Explicit uncertainty**: Failed probes are recorded as failed/incomplete, not as clean assessments. Local System coverage is platform-dependent (Windows remains partial). No CVE matching, exploitation, crawling, or claim of comprehensive vulnerability discovery is performed.

### 6. Interactive Terminal UI (`silber tui`)
- Black, red, and white theme with responsive compact layout for narrow terminals (including Android Termux).
- Keyboard navigation (`Up`/`Down`/`j`/`k`, `0-8` quick select, `Esc`/`q` exit).
- **Beginner / Intermediate / Advanced** detail modes (`m` or `Tab` in TUI, `--mode` in CLI).
- Live spinner animation during background System, Web, Network, Information Gathering, and Vulnerability Assessment operations.
- Works completely standalone without the optional web dashboard.

### Roadmap Modules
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

# Information Gathering (DNS queries + IP classification; no port scanning)
silber gather example.com
silber gather example.com --records A,AAAA,MX,NS,TXT,CNAME --json
silber gather 1.1.1.1 --records A,AAAA

# Vulnerability Assessment (read-only profiles)
silber assess example.com
silber assess https://example.com --profile web --json
silber assess example.com --profile network
silber assess --profile system
```

### Assessment History

System audits, Web scans, Network checks, Information Gathering, and Vulnerability Assessments persist their structured module result and generated report in local SQLite storage. Each completed CLI assessment prints an assessment ID; JSON output includes the persisted record.

```bash
silber history
silber history --module information_gathering
silber history --module web_security --status completed_with_issues
silber history <assessment-id>
silber history <assessment-id> --format json
silber history --limit 20 --offset 20
```

History pages are bounded to 100 records. The TUI's **Reports & History** menu lists saved assessments, supports keyboard selection, and displays report details. Information Gathering uses the platform-configured DNS resolver and does not query external reputation, geolocation, or WHOIS services. `SILBER_DATABASE_PATH` can override the default per-user local database path for isolated/test installations. Older metadata-only rows remain readable and are labeled as lacking a full report.

---

## Platform Verification Status

| Platform | Verification Type | Status |
| --- | --- | --- |
| Windows x86_64 | Runtime (workspace formatting, check, tests, Clippy) | **Verified** |
| Linux | Runtime | Outstanding (CI configured) |
| macOS | Runtime | Outstanding (CI configured) |
| Android Termux | Compile-only (Phase 2A) / Phase 2B pending | Outstanding |

---

## Known Limitations (Alpha)
- System info/hash/inspect, Vulnerability Assessment, and Learning Lab do not create assessment-history entries.
- Windows `system audit` has `Partial` coverage for POSIX-only permission checks.
- Assessment history is local to the configured SQLite database; it is not synchronized or encrypted by SILBER.
- Vulnerability Assessment reports only evidence from included checks; they do not include CVE intelligence or prove the absence of vulnerabilities.

---

## License
Licensed under the MIT License (see `LICENSE`).
