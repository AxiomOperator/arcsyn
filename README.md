# ArcSyn lab

Component versions and the change log are in [comparison.md](comparison.md#versions).

An independent start on a self-hosted WireGuard control plane. No NetBird code, APIs, client compatibility, production configuration or credentials are included.

**This is a lab control plane.** It enrolls devices, records review decisions, and gives approved Linux devices a WireGuard tunnel to the devices that access rules connect them to, with each device's agent admitting only the protocols and ports its rules allow. Use synthetic data and disposable machines on a trusted network. Devices enroll with the `arcsyn-agent` client, which generates the WireGuard key pair locally and sends only the public key. There is no NAT traversal, relay or routing to other networks yet.

## Run in a disposable local lab

Install Python 3, Docker Engine with Compose v2 (or Docker Desktop), and allow access to image and package registries. Run these commands from the project root (the directory containing compose.yaml).

```sh
python3 lab.py
docker compose up --build -d
docker compose logs -f registry
```

On Windows, substitute `py -3 lab.py` for the first command. Wait for the registry listener message, then stop following logs with Ctrl+C. Open [the local registry](http://127.0.0.1:8080). Sign in as `admin` with the value of LAB_ADMIN_PASSWORD from the .env file. That password only creates the first administrator; manage accounts on the **Users** page afterwards. Keep this file private. On Windows the helper restricts its ACL to your account. The helper never changes existing values: run it again after an upgrade to add new settings. The same database password must be retained when reusing the PostgreSQL volume.

**Upgrading from the Mesh Control name:** the Compose project, database account, binaries (`arcsyn`, `arcsyn-agent`), environment variables (`ARCSYN_*`), interface (`arcsyn0`) and credential prefixes all changed, so the renamed lab starts empty. Stop the old stack first with `docker compose -p mesh-control-lab down` (add `-v` to delete its synthetic data), then start as above and enroll devices again.

1. Choose **Add device** and enter `lab-node-01`. Leave the public key blank. The registry shows a single-use enrollment key, valid for 24 hours, as a ready-made `arcsyn-agent enroll` command.
2. Enroll with the lab agent container: `docker compose --profile agent run --rm agent enroll --key <key>`. The device moves from enrolling to pending. Open **Review**, compare the public key with the one the agent printed, select **Approved** and record a reason.
3. Review the device again, quarantine it, then approve or permanently revoke it. Revocation reserves the name and public key in this lab.
4. Open **Users**, add an account with the user role, then enroll a second device as that user: `docker compose --profile agent run --rm agent login --username <user> --name lab-node-02 --force`. The agent prompts for the password. Sign in to the console as that user to see **My devices**.
5. Open **Audit log**. Verify the sequence, notes and actors.
6. Try a real tunnel between two disposable containers: see [Tunnel lab](#tunnel-lab). A second tab submitting an old revision receives a conflict. Nothing is saved: the review reloads the current state and asks you to decide again.

Stop with `docker compose down`. The registry finishes in-flight requests and exits on SIGTERM. Docker reports it healthy once `/healthz` answers. Named volumes remain. Remove the agent's saved key with `docker volume rm arcsyn_agent-state`. No services need privileged mode, a TUN device or network administration rights. The lab publishes the HTTP port on loopback only. To test agents on other machines, set `ARCSYN_BIND=0.0.0.0` in `.env` and run `docker compose up -d registry`: this serves plain HTTP, so passwords, enrollment keys and device credentials cross the network unencrypted. Use it only on a trusted lab network, and set it back when done. Do not proxy the port to other networks.

Use `docker compose --profile services up -d` to additionally start isolated NATS JetStream, Valkey and ClickHouse instances. They have no host ports or application integrations in 0.1. Stop the whole set with `docker compose --profile services down`. The optional services are for local experimentation and need their own credentials, access controls and TLS before integration.

## Tunnel lab

Approval gives a device an overlay address (from `ARCSYN_OVERLAY_PREFIX`, default `100.96.0.0/16`) but no access. Access comes from rules between groups, on the **Access** page:

- Create groups there, and add devices to them from each device's **Review** dialog.
- A rule such as *clients → web, TCP 22, 443* lets approved members of `clients` open connections to approved members of `web` on those ports. Replies flow back; `web` cannot open connections to `clients` without a rule of its own.
- Devices a rule connects become WireGuard peers. The receiving device's agent loads an nftables ruleset on its tunnel interface that drops everything no rule allows. Its other interfaces are untouched.

The `tunnel` profile runs two agent containers, `node-a` and `node-b`, each with only the `NET_ADMIN` capability in its own network namespace. They do not change the host's network.

```sh
docker compose --profile tunnel build
# Add node-a and node-b in the console without public keys, then enroll each with its key:
docker compose --profile tunnel run --rm node-a enroll --key <key for node-a>
docker compose --profile tunnel run --rm node-b enroll --key <key for node-b>
docker compose --profile tunnel up -d node-a node-b
# Approve both, put them in groups, add a rule allowing ICMP from node-a's group to node-b's, then:
docker compose --profile tunnel exec node-a ping -c 3 <node-b address>
```

`python3 tests/tunnel.py` automates this and checks each rule: pending gets nothing, approved devices in no rule cannot connect, a TCP rule opens only its port and only in one direction, ICMP needs its own rule, quarantine cuts both sides, revocation survives restarts, and configurations expire when the registry is unreachable. Start the registry with `ARCSYN_REFRESH_SECONDS=3 ARCSYN_CONFIG_TTL_SECONDS=12` for a fast run.

Agents fetch their configuration every `ARCSYN_REFRESH_SECONDS` (default 30), so access changes reach both sides within about one interval. An agent that cannot reach the registry keeps its last configuration for `ARCSYN_CONFIG_TTL_SECONDS` (default 300) and then removes the interface. Lower values cut access faster when the registry is down; higher values ride out longer registry outages.

## Develop without Docker

Use Rust 1.90 or compatible, Node.js 24, npm, and an empty PostgreSQL 18 database. Set DATABASE_URL to the PostgreSQL connection string for a database owner that can run migrations. Set LAB_ADMIN_PASSWORD (12 to 128 characters) to create the first administrator, named by LAB_ADMIN_USERNAME (default `admin`). For direct execution these must be process environment variables. The Rust binary does not read .env.

```sh
(cd ui && npm ci && npm run build)
cargo test --locked
cargo run --locked
```

`cargo test` runs the pure unit tests. The handler tests need a PostgreSQL role that can create databases; each test gets its own temporary database:

```sh
DATABASE_URL=postgres://postgres:secret@127.0.0.1/postgres cargo test --locked --all-features -- --include-ignored
```

## Agent

`arcsyn-agent` enrolls a device. It never sends its private key, and it does not configure tunnels yet.

```sh
cargo build --release --locked --features agent --bin arcsyn-agent
arcsyn-agent enroll --server http://127.0.0.1:8080 --key <enrollment key>
arcsyn-agent login --server http://127.0.0.1:8080 --username <user> [--name <device>]
arcsyn-agent status
sudo arcsyn-agent up --endpoint <reachable address>:51820   # Linux: run the tunnel
sudo arcsyn-agent down
```

- `enroll` uses a single-use key issued from **Add device** or **Review → New key**.
- `login` signs in with a username and password (prompted, or `ARCSYN_PASSWORD`), enrolls the device under that account and signs out. The device name defaults to the hostname.
- Keys are stored in `%LOCALAPPDATA%\arcsyn` on Windows and `~/.config/arcsyn` elsewhere (override with `--state-dir` or `ARCSYN_AGENT_DIR`). The private key file is readable only by the current user. `--force` replaces an existing enrollment with a new key pair.
- Enrollment also issues a device credential (`device.token`). `up` uses it to fetch the device's configuration; it is separate from any user account and stops working when the device is revoked. Devices enrolled before 0.2 have none: enroll them again with `--force`.
- `up` is Linux only. It needs `CAP_NET_ADMIN` (usually root), iproute2, wireguard-tools and nftables, and manages one interface (`arcsyn0` by default) with `ip` and `wg`, plus an nftables table (`inet arcsyn_arcsyn0`) that filters what arrives on it. It always starts from a clean interface, applies only what the registry returns, removes the interface when the device is not approved or the configuration expires, and exits when the device is revoked. `--endpoint` publishes where peers can reach this device; omit it behind NAT and the device connects out to peers that publish one. Open the UDP listen port (51820 by default) in the host firewall.
- Building on Windows needs the Visual Studio C++ build tools. Without them, use the agent container described above.
- The agent warns when the server URL is plain HTTP and not loopback: passwords and keys would cross the network unencrypted.

Run from the package root so static files resolve correctly. Edit the frontend with `cd ui && npm run dev` after starting the API. Vite forwards /api to the Rust service.

## Verify

With the registry running on port 8080, export LAB_ADMIN_USERNAME and LAB_ADMIN_PASSWORD into the test process, for example `export $(xargs < .env)` in a POSIX shell. Set ARCSYN_URL to test a registry at another address. Use a disposable lab. Tests create persistent synthetic records.

```sh
python3 tests/registry.py
python3 -m pip install playwright
python3 -m playwright install chromium
python3 tests/browser.py
```

The second test can also use a local Chromium binary specified by the CHROMIUM environment variable. See [the architecture and release gates](docs/architecture.md) and [verification notes](docs/verification.md). The [CI workflow](.github/workflows/ci.yml) runs all of these on every push.

## Lab boundaries

- The console and the agent sign in with the same accounts: Argon2id password hashes and 12-hour server-side sessions, stored only as SHA-256 digests. The console keeps its session token in memory until refresh or sign out, and returns to sign-in if the server ends the session. Five failed sign-ins for a username block it for 15 minutes; the counter is in memory and resets on restart.
- Two roles: **admin** (everything) and **user** (enrolls devices from the agent and sees only those). Disabling an account or resetting its password ends its sessions. Account changes are logged to stderr, not the audit log.
- Enrollment keys are single-use, expire after 24 hours, are stored only as SHA-256 digests, and are cancelled by reissuing or revoking the device. Anyone holding a valid key can enroll that one device, so share keys only with the device's operator. Anyone with the token can administer this database. Sign out does not rotate the token.
- Only the format and nonzero length-32 decoded key are checked. There is no proof of possession, OIDC, port-level policy, host firewall management, NAT traversal, relay, routing to other networks, Windows tunnel support or key rotation yet. Device credentials do not expire; revoking the device is the way to cut one off. The architecture plans Entra ID sign-in; local accounts are a lab stand-in.
- Each decision, audit event and outbox entry is committed together. The audit log shows the most recent 200 events. No delivery worker runs. The application database role owns these tables, so this audit history is not tamperproof.
- Dependency lockfiles are included. Docker image tags are mutable. Pin image digests and review dependency licenses before distribution. No project license has been selected.
