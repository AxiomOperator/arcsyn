# Verification

Covers backend 0.3.0, frontend 0.5.0, agent 0.3.0 and deployment 0.4.0. The tunnel test last ran on deployment 0.3.0; 0.4.0 changed only the console build. See [component versions](../comparison.md#versions).

Last run 2026-12-23 on Windows 11 (arm64) with Docker 29.10 (WSL2 kernel 6.18) and Python 3.15. Rust ran in the `rust:1.90-bookworm` image.

| Test | Result |
|---|---|
| Rust 1.90: 12 unit tests, 10 handler tests against PostgreSQL 18, 4 agent tests (`--all-features --include-ignored`) | Passed |
| `cargo clippy --all-targets --all-features -D warnings -W clippy::pedantic`, `cargo fmt --check`, Prettier | Clean |
| Clean npm install from lock, TypeScript and Vite production build | Passed. `npm audit --omit=dev`: 0 vulnerabilities |
| Docker image build and `docker compose up --wait` with PostgreSQL 18 | Passed. Registry healthy; exits 0 on SIGTERM |
| `tests/registry.py` | Passed: sessions, roles, throttling, headers, validation, uniqueness, concurrency, transitions, audit, enrollment keys, agent enrollment, account disabling |
| `tests/browser.py` (Chromium via Playwright) | Passed: sign-in, enrollment key, review, stale review, audit, overlay address, peering from the review dialog, change log tabs against comparison.md, users, mobile layout, session expiry, user-role view, no CSP violations |
| `tests/tunnel.py`: kernel WireGuard between two agent containers, refresh 3 s, TTL 12 s | Passed. Pending: no interface. Approved without peering: address, no reachability. Peered: ping in 1.8 s. Quarantine: access cut in 3.7 s on both sides. Reapproval restores. Revocation stops the agent, also after restart. Registry stopped: interface removed 9.8 s later, restored 3 s after it returned |
| `arcsyn-agent enroll` and `login` in the Compose agent image | Enrolled by key and by password; refused key reuse, re-enrollment without `--force` and a wrong password; private key and device credential stored mode 0600 |
| Two Linux VMs, Windows agent, interactive password prompt, optional `services` profile | Not exercised |

Only synthetic data was used, in a scratch copy with its own Compose project name. The tunnel test changed only the test containers' own network namespaces.

The [browser capture](registry.png) shows synthetic devices left by the test suites. A fresh registry starts empty.
