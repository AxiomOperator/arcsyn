# Verification

Covers backend 0.4.0, frontend 0.7.0, agent 0.4.0 and deployment 0.5.0. See [component versions](../comparison.md#versions).

Last run 2026-12-23 on Windows 11 (arm64) with Docker 29.10 (WSL2 kernel 6.18) and Python 3.15. Rust ran in the `rust:1.90-bookworm` image.

| Test | Result |
|---|---|
| Rust 1.90: 11 unit tests, 11 handler tests against PostgreSQL 18, 8 agent tests (`--all-features --include-ignored`) | Passed |
| `cargo check --features agent --target x86_64-pc-windows-gnu` (mingw, in Docker) | Passed: the agent compiles for Windows. `scripts/build-windows-agent.ps1` parses; not yet run on Windows |
| `cargo clippy --all-targets --all-features -D warnings -W clippy::pedantic`, `cargo fmt --check`, Prettier | Clean |
| Clean npm install from lock, TypeScript and Vite production build | Passed. `npm audit --omit=dev`: 0 vulnerabilities |
| Docker image build and `docker compose up --wait` with PostgreSQL 18 | Passed. Registry healthy; exits 0 on SIGTERM |
| `tests/registry.py` | Passed: sessions, roles, throttling, headers, validation, uniqueness, concurrency, transitions, audit including sign-ins (none for unknown usernames), enrollment keys, agent enrollment, account disabling |
| `tests/browser.py` (Chromium via Playwright) | Passed: sign-in, enrollment key, review, stale review, audit, overlay address, groups and rules on the Access page and in the review dialog, port validation, group-in-use refusal, admin events in the audit log, change log tabs against comparison.md, users, mobile layout, session expiry, user-role view, no CSP violations |
| `tests/tunnel.py`: kernel WireGuard between two agent containers, refresh 3 s, TTL 12 s | Passed. Pending: no interface. Approved in no rule: address and a drop-all nftables table, no reachability. Rule clients → web TCP 8080: port 8080 reachable in 1.2 s; port 9090, ICMP and the reverse direction blocked. ICMP rule: ping in 1.8 s, blocked again 1.8 s after deletion. Quarantine: access cut in 2.5 s, interface and table removed. Reapproval restores. Revocation stops the agent, also after restart. Registry stopped: interface and table removed 12.7 s later (TTL 12 s), restored 2.1 s after it returned |
| `arcsyn-agent enroll` and `login` in the Compose agent image | Enrolled by key and by password; refused key reuse, re-enrollment without `--force` and a wrong password; private key and device credential stored mode 0600 |
| Two Linux VMs, Windows agent build on Windows, interactive password prompt, optional `services` profile | Not exercised |

Only synthetic data was used, in a scratch copy with its own Compose project name. The tunnel test changed only the test containers' own network namespaces.

The [browser capture](registry.png) shows synthetic devices left by the test suites. A fresh registry starts empty.
