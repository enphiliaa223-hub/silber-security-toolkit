# Contributing to SILBER Security Toolkit

Thank you for your interest in contributing to SILBER!

For private vulnerability reports, follow [SECURITY.md](SECURITY.md). Do not disclose sensitive details in public issues.

## Safety & Defensive Scope
SILBER is strictly a **defensive** cybersecurity and educational toolkit. Contributions must never include:
- Automatic exploitation or destructive payloads
- Credential theft or brute-force utilities
- Stealth, evasion, or malware capabilities
- Unbounded network scanning or crawling

All checks must clearly distinguish `Passed`, `Issue`, and `NotEvaluated` / `Unsupported` states, redact sensitive values (secrets, cookie values, URL credentials/query values), and avoid fabricated results.

## Development Workflow
1. Fork and create a feature branch.
2. Make focused changes in the appropriate crate (`silber-common`, `silber-core`, `silber-cli`, `silber-tui`, `silber-report`, `silber-storage`, `silber-api`).
3. Run all quality gates before opening a pull request:
   ```bash
   cargo fmt --check
   cargo check --workspace
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   ```
4. Use local mock servers for network/web tests; never depend on public websites in automated tests.
5. Clearly state which platforms were runtime-verified vs compile-only verified.
