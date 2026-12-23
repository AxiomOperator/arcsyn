# 0.1 verification

Last run 2026-12-23 on Windows 11 (arm64) with Docker 29.10 and Python 3.15. Rust ran in the `rust:1.90-bookworm` image.

| Test | Result |
|---|---|
| Rust 1.90 build, 9 unit tests and 7 handler tests against PostgreSQL 18 (`--all-features --include-ignored`) | Passed |
| `cargo clippy --all-targets --all-features -D warnings -W clippy::pedantic`, `cargo fmt --check` | Clean |
| Clean npm install from lock, TypeScript and Vite production build on Node 26 | Passed. `npm audit --omit=dev`: 0 vulnerabilities |
| Docker image build and `docker compose up --wait` with PostgreSQL 18 | Passed. First administrator created from LAB_ADMIN_PASSWORD; registry healthy |
| `lab.py` against a 0.1 `.env` (LAB_ADMIN_TOKEN only) | Added LAB_ADMIN_USERNAME and LAB_ADMIN_PASSWORD, kept existing values |
| `docker compose stop` | Registry exits 0 on SIGTERM |
| `tests/registry.py` | Passed: sessions, sign-out, throttling, roles (403 for user role), headers, validation, uniqueness, concurrency, transitions, audit actors, enrollment keys (single use, reissue, cancel on revoke), agent enrollment by session, disabling accounts ends sessions |
| `tests/browser.py` (Chromium via Playwright) | Passed: password sign-in, enrollment key shown once as a command, enrollment, review, stale review, audit, add user, mobile layout, session expiry, user-role view, no CSP violations |
| `mesh-agent` in the Compose `agent` profile | Enrolled by key and by username/password; refused reuse of a key, re-enrollment without `--force` and a wrong password; private key stored mode 0600 and never sent |
| Interactive password prompt, agent on Windows | Not exercised. The prompt was bypassed with MESH_PASSWORD; no native Windows build tools on the test machine |
| Optional `services` profile (NATS, Valkey, ClickHouse) | Not exercised |

Only synthetic data was used, in a scratch copy with its own Compose project name. No changes were made to a network, tenant or existing deployment.

The [browser capture](registry.png) shows synthetic entries from the first 0.1 test run. A fresh registry starts empty.
