# SILBER Security Toolkit — Security Audit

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
