# SILBER Security Toolkit — Security Audit

## 1.0.0-rc.1 Public-Release Preparation Review
- Reviewed the six original `master` commits, tracked file inventory, source changes, `.gitignore`, MIT `LICENSE`, `CONTRIBUTING.md`, README, and existing audit notes before repository visibility changes.
- Heuristic scans of reachable history and source changes found no PEM private-key blocks, common GitHub/AWS/Slack token shapes, common literal credential assignments, or the local developer workspace path. No database, environment, key, certificate, or log files are tracked in the published history.
- A Cargo metadata inventory found 347 locked third-party packages, all with declared license expressions. This is metadata inventory only, not a legal compatibility opinion.
- A dedicated secret scanner is not installed. GitHub Secret Scanning was disabled while the repository was private and remains disabled after publication; the alerts endpoint is unavailable. Pattern checks are not a guarantee that every credential format or historical secret is absent.
- Historical author/committer identities and a commit-message email were found. With explicit authorization, all seven commits (the six original commits plus the finalization commit) were rewritten to use the project contributor identity, and non-project email strings in messages were removed while preserving the Copilot co-author trailer.
- Before removing local recovery refs, verified all seven rewritten commits had tree-identical counterparts, all author/committer identities matched the project identity, and no unexpected email strings remained in commit messages. The rewritten branch was pushed and verified remotely; the recovery refs were then removed. Follow-up commits also use the project identity.
- No credential rotation was indicated by the heuristic credential scan.

## Phase 2C — Network Security (Independent Read-Only Audit)
Scope: `crates/silber-core/src/network.rs`, `crates/silber-cli/src/main.rs` (`NetworkCommands`, `run_network`), `crates/silber-tui/src/lib.rs` (`NetworkPrompt`, `start_network_check`).

### Findings & Remediation
1. **[Medium] Multi-IP / Dual-Stack DNS Resolution Only Probed `resolved_ips[0]`**
   - **Remediation**: Probed up to 4 resolved IPs per port within `NETWORK_BUDGET` until one connects or all fail.
2. **[Low] Bracketed IPv6 Literals (`[::1]`) and `host:port` / Query-Fragment Inputs in `validate_host`**
   - **Remediation**: Normalized valid `[v6]` literals and rejected `?`, `#`, `\`, and unparsed `:` inputs with `SilberError::Validation`.
3. **[Low] Synchronous DNS Resolution (`to_socket_addrs`) Not Bounded by `NETWORK_BUDGET`**
   - **Remediation**: Wrapped `to_socket_addrs` in `resolve_host_bounded` using `recv_timeout(remaining)` against `deadline`.
4. **[Informational] Consistent `MAX_PORTS` & `NotEvaluated` on Budget Exhaustion**
   - **Remediation**: Deduplicated before `MAX_PORTS` check and emitted `NotEvaluated` for `NET-CLEARTEXT-PORTS` / `NET-REMOTE-ADMIN` when applicable ports were skipped due to budget exhaustion.

## Phase 2B — Web Security (Independent Read-Only Audit)
Scope: `crates/silber-core/src/web/{mod.rs,fetch.rs,analyze.rs,tls.rs}` and `crates/silber-cli/src/main.rs` (`WebCommands`, `run_web`).

### Findings & Remediation
1. **[Low] `SCAN_BUDGET` (45s) defined but not enforced**
   - **Remediation**: Enforced `deadline = Instant::now() + SCAN_BUDGET` in `fetch_target`, clamping per-hop `timeout` to `options.timeout.min(remaining)`.

## Phase 2D
- Read-only DNS/IP classification. No TLS cert parsing. Host validation enforced.
