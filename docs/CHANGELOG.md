# SILBER Security Toolkit — Changelog

## Milestone E — Vulnerability Assessment
- Replaced the empty VA placeholder with bounded Web, local System, and Network profiles composed from existing module results; no CVE matching or exploitation is performed.
- Added stable finding IDs, classification, confidence, affected target/module, evidence, remediation, execution status, and retained source-module results.
- Added origin-root HTTP/HTTPS checks with 5-second request timeouts, one-redirect caps, 64 KiB body limits, and redirect scope enforcement; URL query values are not copied into probes.
- Added `silber assess`, asynchronous TUI profile selection, complete SQLite report/result persistence, and history retrieval through existing storage.
- Extended JSON/Markdown/HTML/CSV report findings with backward-compatible confidence/target/module metadata.
- Independent review identified and drove fixes for custom-port redirect scope and partial-result status reporting; all four Windows workspace gates passed afterward (100 tests, formatting/check/strict Clippy clean).

## Milestone D — Information Gathering
- Replaced the unbounded `ToSocketAddrs` placeholder with validated domain/IP targets and bounded A, AAAA, MX, NS, TXT, and CNAME queries using the host-configured Hickory resolver.
- DNS empty answers, NXDOMAIN, SERVFAIL, timeouts, and resolver errors remain distinct in structured results; returned records and IP classifications become informational findings.
- Added `silber gather` and a background TUI target flow; both persist the raw result and reconstructed report through the existing SQLite history.
- Added mock-resolver, validation, report-adapter, CLI persistence/history, and TUI history/state tests.
- Windows x86_64 final gates passed: 87 tests, formatting/check/strict Clippy clean; live configured-resolver smoke returned A, AAAA, MX, NS, and TXT data and persisted its report for history retrieval.

## Milestone C — End-to-End Storage Integration
- Added a backward-compatible SQLite migration for full report and original module-result JSON persistence.
- Added transaction-backed assessment storage, ID retrieval, filtered bounded history queries, and legacy metadata-only support.
- Connected actual System Audit, Web, and Network CLI/TUI executions to report generation and local persistence.
- Added CLI history listing/detail rendering and TUI selectable history/detail screens.
- Added tests for filters, pagination, empty/missing results, corrupt databases, duplicate IDs, report reconstruction, CLI workflows, and legacy schema migration.
- Final Windows workspace gates passed: 72 tests, formatting/check/strict Clippy clean.

## Phase — Milestone B: Reporting Security & Completeness
- Neutralized CSV spreadsheet formula prefixes and retained CSV quote escaping.
- Expanded HTML reports to render assessment findings, severity, evidence, explanation, remediation, and known limitations.
- Added format-specific HTML and CSV tests.
- Verified 59 workspace tests and strict Clippy with no warnings.

## Phase 2C — Network Security
- Added `crates/silber-core/src/network.rs` (`NetworkSecurityModule`, `validate_host`, `parse_ports`, `check_network`, `check_network_with_timeout`) with bounded DNS resolution, max 16 TCP ports, per-port timeout (`2s`), and 15s `NETWORK_BUDGET`.
- Registered `pub mod network;` and `NetworkSecurityModule` in `crates/silber-core/src/lib.rs`, marking `ModuleId::NetworkSecurity` as `ModuleStatus::Ready`.
- Added `silber network check <host> [--ports <ports>] [--json]` in `crates/silber-cli/src/main.rs` and `[02] Network Security` interactive flow in `crates/silber-tui/src/lib.rs`.
- Remediated independent audit findings: dual-stack multi-IP probing, bracketed IPv6 & URL-like input rejection in `validate_host`, bounded DNS resolution timeout, and `NotEvaluated` reporting on budget exhaustion.

## Phase 2B — Web Security
- Registered `pub mod web;` and `WebSecurityModule` in `crates/silber-core/src/lib.rs`, marking `ModuleId::WebSecurity` as `ModuleStatus::Ready`.
- Added `SilberError::Network(String)` in `crates/silber-common/src/lib.rs`.
- Added `silber web scan <url> [--port <port>] [--json]` CLI subcommand and `--mode <beginner|intermediate|advanced>` flag in `crates/silber-cli/src/main.rs`.
- Upgraded `crates/silber-tui/src/lib.rs` with black/red/white theme, compact Termux layout, spinner animations, and interactive Web/System/Network execution.
- Prepared GitHub Alpha files: `README.md`, `CONTRIBUTING.md`, `.gitignore`, `.github/workflows/ci.yml`.

## Phase 2D — Information Gathering
- Added info_gathering module: DNS resolution, IP classification, host validation.
- Registered InformationGatheringModule in ModuleRegistry (status Partial).
- CLI and TUI integration remain incomplete.

## Phase 2G — Integration & Stabilization
- All six modules remain registered.
- Readiness metadata distinguishes Ready, Partial, and PendingImplementation modules.
