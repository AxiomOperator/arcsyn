# Verification

Covers backend 0.5.0, frontend 0.8.0, agent 0.4.0 and deployment 0.6.0. See [component versions](../comparison.md#versions).

Last run 2026-12-23 on Windows 11 (arm64) with Docker 29.10 (WSL2 kernel 6.18) and Python 3.15. Rust ran in the `rust:1.90-bookworm` image.

| Test | Result |
|---|---|
| Rust 1.90: 11 unit tests, 12 handler tests against PostgreSQL 18 (including `/api/stats` counts and its admin-only access), 8 agent tests (`--all-features --include-ignored`) | Passed |
| `cargo check --features agent --target x86_64-pc-windows-gnu` (mingw, in Docker) | Passed: the agent compiles for Windows. `scripts/build-windows-agent.ps1` parses; not yet run on Windows |
| `cargo clippy --all-targets --all-features -D warnings -W clippy::pedantic`, `cargo fmt --check`, Prettier | Clean |
| Clean npm install from lock, TypeScript and Vite production build | Passed with TanStack Router 1.172, Query 5.108, Table 9.3 and Charts 1.6; the Overview page builds as its own chunk. `npm audit --omit=dev`: 0 vulnerabilities |
| Docker image build and `docker compose up --wait` with PostgreSQL 18 | Passed. Registry healthy; exits 0 on SIGTERM |
| `tests/registry.py` | Passed: sessions, roles, throttling, headers, validation, uniqueness, concurrency, transitions, audit including sign-ins (none for unknown usernames), enrollment keys, agent enrollment, account disabling |
| `tests/browser.py` (Chromium via Playwright) | Passed: sign-in, enrollment key, review, stale review, audit, overlay address, groups and rules on the Access page and in the review dialog, port validation, group-in-use refusal, admin events in the audit log, audit filter in the URL, device sorting in the URL with `aria-sort` and natural order, status filter, Overview charts and their value tables (counts match the test's own actions), change log tabs against comparison.md, users, mobile layout including the Overview, session expiry, user-role view, no CSP violations |
| Screenshots of Overview, Devices, Users and Access in both themes, and the Overview at 390 px | Text contrast at least 4.5:1 (3:1 for large text), no sideways scrolling, no CSP violations |
| `tests/tunnel.py`: kernel WireGuard between two agent containers, refresh 3 s, TTL 12 s | Passed. Pending: no interface. Approved in no rule: address and a drop-all nftables table, no reachability. Rule clients → web TCP 8080: port 8080 reachable in 1.2 s; port 9090, ICMP and the reverse direction blocked. ICMP rule: ping in 1.8 s, blocked again 1.8 s after deletion. Quarantine: access cut in 3.1 s, interface and table removed. Reapproval restores. Revocation stops the agent, also after restart. Registry stopped: interface and table removed 9.3 s later (TTL 12 s), restored 3.3 s after it returned |
| `arcsyn-agent enroll` and `login` in the Compose agent image | Enrolled by key and by password; refused key reuse, re-enrollment without `--force` and a wrong password; private key and device credential stored mode 0600 |
| Two Linux VMs, Windows agent build on Windows, interactive password prompt, optional `services` profile | Not exercised |

Only synthetic data was used, in a scratch copy with its own Compose project name. The tunnel test changed only the test containers' own network namespaces.

The [browser capture](registry.png) shows synthetic devices left by the test suites. A fresh registry starts empty.
