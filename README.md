# SILBER Security Toolkit (`v1.0.0-rc.1`)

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

**SILBER** is a terminal-based cybersecurity and ethical hacking toolkit written in Rust. It combines read-only defensive assessments, local reporting, and an offline learning environment.

> **Release candidate:** `1.0.0-rc.1` is not a formal v1.0 release. Platform readiness and verification status are tracked in [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md). Use assessment modules only on systems and targets you own or are explicitly authorized to assess.

---

## Implemented Features (Release Candidate)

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

### 6. Security Learning Lab (`Ready`)
- **Offline lessons** (`silber learn list|show|practice|progress`): Nine built-in lessons cover networking, DNS, HTTP/HTTPS, TLS trust, security headers, authentication/authorization, secure configuration, defensive incident analysis, and evidence quality.
- **Three difficulty levels**: Beginner, Intermediate, and Advanced each include three lessons. Progression recommendations do not lock lessons.
- **Interactive quizzes**: Multiple-choice answers are graded locally; explanations and correct choices appear only after submission. A score of at least 70% marks a lesson complete.
- **Local progress**: Attempt count, best score, last attempt, and completion timestamps are stored under bounded, versioned SQLite application-setting keys. Learning data does not create security assessment records.

### 7. Interactive Terminal UI (`silber`)
- Running `silber` or `silber tui` opens the branded interactive menu.
- Black, red, and white theme with a compact layout for narrow terminals.
- Respects `NO_COLOR` and `TERM=dumb` by using terminal-default colors; menu labels and numbers remain explicit.
- Keyboard navigation (`Up`/`Down`/`j`/`k`, `0-8` quick select, `Enter`, `Esc`/`b` back, `q` exit, `Ctrl+C` exit).
- **Beginner / Intermediate / Advanced** detail modes (`m` or `Tab` in TUI, `--mode` in CLI).
- Learning Lab catalog, lesson details, interactive quizzes, feedback, and progress history.
- Live spinner animation during background System, Web, Network, Information Gathering, Vulnerability Assessment, and Learning Lab storage operations.
- The main menu includes Web Security, Network Security, System Security, Information Gathering, Vulnerability Assessment, Security Learning Lab, Reports & History, Settings, and Exit.

```text
[01] Web Security
[02] Network Security
[03] System Security
[04] Information Gathering
[05] Vulnerability Assessment
[06] Security Learning Lab
[07] Reports & History
[08] Settings
[00] Exit
```

---

## Installation & Build Instructions

The supported installation paths, OS prerequisites, update/uninstall steps, and Termux caveats are documented in [docs/USAGE.md](docs/USAGE.md). Platform-specific verification is tracked in [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md).

### Build from Source
```bash
cargo build --release -p silber-cli --locked
```
The binary is `target/release/silber` (`target\release\silber.exe` on Windows). This source build is the development path; do not infer platform support from a successful build on another OS.

---

## Usage Examples

```bash
# Show platform info and module readiness
silber status

# Launch interactive TUI
silber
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

# Offline Learning Lab
silber learn list
silber learn show dns-fundamentals
silber learn practice networking-basics
silber learn progress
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

See the verification matrix in [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md). The current developer environment is Windows 11 x86_64; GitHub Actions is configured to exercise Windows, Linux x86_64/ARM64, and macOS. Android/Termux remains a separately documented target and is not represented as runtime-verified.

---

## Known Limitations
- System info/hash/inspect, Vulnerability Assessment, and Learning Lab do not create assessment-history entries.
- Windows `system audit` has `Partial` coverage for POSIX-only permission checks.
- Assessment history is local to the configured SQLite database; it is not synchronized or encrypted by SILBER.
- Vulnerability Assessment reports only evidence from included checks; they do not include CVE intelligence or prove the absence of vulnerabilities.
- SILBER remains a release candidate with no formal v1.0 GitHub Release. Windows, Linux x86_64/ARM64, and macOS Intel archives with verified SHA-256 files are available as workflow artifacts from [CI run 52281319999](https://github.com/enphiliaa223-hub/silber-security-toolkit/actions/runs/52281319999). The latest Apple Silicon artifact retry was cancelled before runner startup; see the platform matrix for verification details.
- Network and system results depend on the local OS, resolver, permissions, and available terminal capabilities; consult the platform matrix before relying on a check.

---

## License
Licensed under the MIT License (see `LICENSE`).

## Project documentation
- [Usage and installation](docs/USAGE.md)
- [Platform support and verification matrix](docs/PLATFORM_SUPPORT.md)
- [Security reporting](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
