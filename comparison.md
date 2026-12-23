# Feature comparison: ArcSyn and NetBird

Compares ArcSyn ([versions](#versions) below) with NetBird as documented on 2026-12-23. NetBird is a mature, production overlay network. ArcSyn is an early, independent lab build that uses NetBird only as a feature reference (see [architecture](docs/architecture.md)). Read this chart as a gap analysis, not a like-for-like product comparison.

**Legend**

| Mark | Meaning |
|---|---|
| ✅ | Available |
| 🟡 | Partial or limited (see notes) |
| ❌ | Not available |
| 💲 | NetBird paid tier only: Cloud Team/Business, or self-hosted Enterprise license |
| ❔ | Not stated in the NetBird sources read |

The **NetBird** column describes the free, self-hosted Community Edition unless marked 💲. ArcSyn has no paid tiers.

## Versions

Each ArcSyn component is versioned independently as major.minor.bugfix. While a major version is 0 (lab stage), incompatible changes bump minor and are marked **Breaking**. Rules: [AGENTS.md](AGENTS.md).

| Component | Version | Covers |
|---|---|---|
| Backend | 0.5.0 | Registry server, API, database migrations |
| Frontend | 0.8.0 | Admin console (`ui/`) |
| Agent | 0.4.0 | `arcsyn-agent` device client |
| Deployment | 0.6.0 | Dockerfile, Compose file, `lab.py` |

## Summary

| Area | NetBird | ArcSyn (lab) |
|---|---|---|
| Maturity | Production, many platforms | Lab: synthetic data, disposable hosts |
| Tunnels | Peer-to-peer WireGuard with NAT traversal and relay | WireGuard between Linux peers that can reach each other directly |
| Identity | Embedded local users plus external OIDC IdPs and MFA | Local username and password accounts |
| Access control | Group policies with protocols, ports and posture checks | Group rules with protocols and ports after mandatory approval, enforced by the receiving device |
| Networks and DNS | Routes, Networks resources, exit nodes, private DNS | Overlay addresses only |
| Audit | Activity events; streaming 💲 | Transactional audit log of devices, accounts, sign-ins, groups and rules, with outbox; no streaming |

## 1. Project and licensing

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Open source | ✅ | ❌ | NetBird: BSD-3 client, AGPLv3 management, signal and relay. ArcSyn: no license selected yet |
| Free self-hosting | ✅ | ✅ | NetBird Community Edition has no time limit |
| Hosted cloud service | ✅ | ❌ | |
| Paid self-hosted tier | ✅ | ❌ | NetBird Enterprise license (`NB_LICENSE_KEY`) |
| Licensing telemetry | 🟡 | ❌ | NetBird Enterprise sends aggregate usage counters to its license server |
| Multi-tenant / MSP | 💲 | ❌ | NetBird MSP portal is Cloud-only; self-hosted NetBird is single-account |

## 2. Deployment and server architecture

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| One-command self-host | ✅ | ✅ | NetBird `getting-started.sh`; ArcSyn `lab.py` plus `docker compose up` |
| Unattended install | ✅ | 🟡 | NetBird has unattended variables and a setup API. ArcSyn's `.env` generator and Compose file are scriptable |
| Components | Management, Signal, Relay, Dashboard, optional Proxy | One Rust service with built-in UI, plus PostgreSQL | NATS, Valkey and ClickHouse are optional in ArcSyn and not integrated |
| Database | ❔ | ✅ PostgreSQL 18 | |
| Public ports needed | TCP 443, UDP 3478 (TCP 80 for redirects) | None for the registry; it publishes loopback only unless `ARCSYN_BIND` says otherwise | ArcSyn peers need their WireGuard UDP port (51820) open to each other |
| High-availability control plane | 💲 | ❌ | NetBird Enterprise: active-active Management and Signal |
| Graceful shutdown and health check | ❔ | ✅ | ArcSyn exits cleanly on SIGTERM; image includes a HEALTHCHECK |
| Kubernetes / Helm | ✅ | ❌ | NetBird publishes Helm docs |

## 3. Client platforms

| Platform | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Linux | ✅ | ✅ | ArcSyn: enrollment and tunnel (`arcsyn-agent up`) |
| Windows | ✅ | 🟡 | ArcSyn enrolls but cannot run a tunnel yet. Native builds need Visual Studio C++ build tools |
| macOS | ✅ | 🟡 | ArcSyn: enrollment should build; untested; no tunnel |
| iOS, Android, Apple TV, Android TV | ✅ | ❌ | |
| FreeBSD, pfSense, OPNsense | ✅ | ❌ | |
| MikroTik, OpenWrt, Synology, TrueNAS, Unraid, Proxmox, Raspberry Pi | ✅ | ❌ | |
| Docker container | ✅ | ✅ | ArcSyn `agent`, `node-a` and `node-b` lab images |
| Desktop GUI | ✅ | ❌ | ArcSyn agent is CLI only |
| Browser client | ✅ | ❌ | NetBird: WebAssembly browser SSH and RDP |
| Kernel WireGuard | ✅ | ✅ | ArcSyn uses the Linux kernel module via `ip` and `wg` |
| Userspace WireGuard | ✅ | ❌ | NetBird always uses userspace on Windows and macOS |

## 4. Connectivity

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| WireGuard data plane | ✅ | ✅ | |
| Peer-to-peer mesh | ✅ | ✅ | ArcSyn: only between devices a rule connects |
| NAT traversal (ICE/STUN) | ✅ | ❌ | ArcSyn: at least one side of each pair needs a reachable `--endpoint` |
| Signal service | ✅ | ❌ | ArcSyn peers learn endpoints from the registry |
| Relay fallback | ✅ | ❌ | NetBird Cloud has geo-distributed relays; self-hosted runs one relay; external relays 💲 |
| Lazy connections | ✅ | ❌ | NetBird closes idle userspace connections after 15 minutes by default |
| Quantum resistance (Rosenpass) | ✅ | ❌ | |
| IPv6 overlay | ✅ | ❌ | ArcSyn overlay is IPv4 only. IPv6 endpoints are accepted |
| Persistent keepalive | ❔ | ✅ | ArcSyn sets 25 s |
| Endpoint publication | ✅ (automatic) | 🟡 | ArcSyn: the agent reports a static `--endpoint`; no discovery |

## 5. Identity and authentication

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Local user accounts | ✅ | ✅ | NetBird: embedded Dex (v0.62+). ArcSyn: Argon2id hashes, 12-hour server-side sessions |
| External OIDC / SSO (Entra ID, Google, Okta, others) | ✅ | ❌ | Entra ID sign-in is ArcSyn's planned Milestone 1 |
| MFA | ✅ | ❌ | NetBird: through the IdP |
| Enterprise IdP SSO | 💲 | ❌ | NetBird Free offers social SSO only |
| IdP group sync / SCIM | 💲 | ❌ | NetBird: pull (Google Workspace, Entra ID) and SCIM push (Entra ID, Okta, JumpCloud, generic) |
| Periodic re-authentication | ✅ | 🟡 | ArcSyn console sessions expire after 12 hours |
| Roles | ✅ | 🟡 | ArcSyn: admin and user only |
| User invites | 💲 | ❌ | NetBird: Cloud. ArcSyn: an admin creates the account and shares the password |
| User approval | ✅ | ❌ | ArcSyn accounts exist only when an admin creates them |
| Disable account / reset password | ❔ | ✅ | ArcSyn ends the account's sessions when either happens |
| Sign-in lockout | ❔ | ✅ | ArcSyn: more than 5 attempts per username in 15 minutes are refused; stored in the database, so it survives restarts |
| API tokens / service users | 🟡 | ❌ | NetBird docs read mention a personal access token for the setup API |
| Same accounts for console and client | ✅ | ✅ | `arcsyn-agent login` uses console accounts |

## 6. Device enrollment and lifecycle

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Enroll by user sign-in on the client | ✅ | ✅ | `arcsyn-agent login --username` |
| Enroll by pre-issued key | ✅ setup keys | ✅ enrollment keys | |
| Single-use keys | ✅ | ✅ | Every ArcSyn key is single-use and bound to one named device |
| Reusable keys with usage limit | ✅ | ❌ | |
| Key expiry | ✅ (optional, default 7 days) | ✅ (fixed 24 hours) | |
| Reissue / cancel a key | ✅ | ✅ | ArcSyn: reissuing cancels the old key; revoking the device cancels it |
| Auto-assign groups from key | ✅ | ❌ | ArcSyn has no groups |
| Ephemeral peers | ✅ | ❌ | NetBird removes them after 10 minutes offline |
| Device approval before access | 💲 | ✅ | Mandatory and free in ArcSyn: devices start pending |
| Device states | ❔ | ✅ | ArcSyn: enrolling, pending, approved, quarantined, revoked |
| Quarantine and reapprove | ❔ | ✅ | |
| Permanent revocation | ✅ | ✅ | ArcSyn revocation is terminal and reserves the name and key |
| Private key generated on the device | ✅ | ✅ | ArcSyn sends only the public key |
| Proof of key possession at enrollment | ❔ | ❌ | Planned in ArcSyn Milestone 1 |
| Separate device credential | ❔ | ✅ | ArcSyn `asd_` token; stored as a digest; invalid after revocation |
| Key rotation | ❔ | ❌ | ArcSyn: re-enroll with `--force` |
| Stale-review protection | ❔ | ✅ | ArcSyn: per-device revisions; conflicting decisions get 409 |

## 7. Access control and policy

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Default deny | 🟡 | ✅ | NetBird creates a full-mesh "Default" policy and recommends deleting it. ArcSyn approval grants nothing until a rule connects the device's groups |
| Groups | ✅ | ✅ | ArcSyn: manual membership; IdP groups are not synced |
| Policies between groups | ✅ | ✅ | ArcSyn: replaced pairwise peering in Backend 0.4.0 |
| Protocol and port rules | ✅ | ✅ | ArcSyn: TCP, UDP, ICMP or all; up to 32 ports or ranges per rule |
| Port ranges | ✅ (v0.48+) | ✅ | |
| Unidirectional rules | ✅ | ✅ | ArcSyn rules always are: replies flow back, new connections only from source to destination. Bidirectional access takes two rules |
| Posture checks | 🟡 💲 | ❌ | NetBird: client version, OS version, country/region, network range, running process, certificate; pricing lists them under Business |
| Mid-session re-evaluation | ✅ | 🟡 | NetBird posture checks (v0.74+). ArcSyn: state changes reach both peers within one refresh interval |
| EDR / MDM integration | 💲 | ❌ | NetBird: CrowdStrike, SentinelOne, Intune and others |
| Host firewall management | ❔ | 🟡 | ArcSyn: the agent filters traffic arriving on its tunnel interface with nftables (Linux); other interfaces are untouched |
| Visual access graph | ✅ | ❌ | NetBird Control Center |

## 8. Networking, routing and DNS

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Overlay address allocation | ✅ | ✅ | ArcSyn: `ARCSYN_OVERLAY_PREFIX`, assigned on first approval, never reused |
| Routes to LANs | ✅ | ❌ | |
| Networks resources (IP, CIDR, range, domain, wildcard) | ✅ | ❌ | |
| High-availability routing peers | ✅ | ❌ | |
| Masquerade | ✅ | ❌ | |
| Exit nodes | ✅ | ❌ | |
| Reverse proxy with automatic TLS | ✅ | ❌ | NetBird Proxy, optional CrowdSec |
| Private DNS for peers | ✅ | ❌ | NetBird details not verified |
| Custom DNS zones | ✅ | ❌ | |
| Domain-based DNS routes | ✅ | ❌ | |

## 9. Remote access and extras

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Built-in SSH server | ✅ | ❌ | NetBird: OIDC auth, group-to-OS-user mapping, SFTP, SCP, port forwarding |
| Browser SSH / RDP | ✅ | ❌ | |
| VNC, remote jobs | ❔ | ❌ | Listed in NetBird docs navigation; not read |
| Multi-profile client | ✅ | ❌ | |
| AI agent networking | 🟡 (beta) | ❌ | NetBird Agent Network beta |

## 10. Observability and audit

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Audit / activity log | ✅ 💲 | ✅ | NetBird pricing lists audit logging from Team. ArcSyn records device decisions, enrollment and group changes, account changes, sign-ins and sign-outs, and group and rule changes, each with its actor |
| Audit written atomically with the change | ❔ | ✅ | ArcSyn: decision, audit event and outbox entry in one transaction |
| Account changes audited | ❔ | ✅ | ArcSyn: creation, disable and enable, password reset, sign-in (failed attempts only for existing accounts), lockout and sign-out |
| Audit / event streaming | 💲 | ❌ | NetBird: Datadog, S3, Firehose, SentinelOne, Splunk, Wazuh, generic HTTP. ArcSyn has an outbox but no delivery worker |
| Traffic / flow events | 💲 | ❌ | |
| Agent last-seen and endpoint | ✅ | ✅ | |
| Notifications (email, webhook, Slack) | 🟡 | ❌ | NetBird: routing-peer disconnect alerts |
| Grafana dashboard | 💲 | ❌ | |
| Tamper-resistant audit | ❔ | ❌ | ArcSyn's database role can modify its own audit tables |

## 11. Management and automation

| Feature | NetBird | ArcSyn | Notes |
|---|---|---|---|
| Web dashboard | ✅ | ✅ | |
| Overview charts | ✅ | 🟡 | ArcSyn: devices by status, agent check-in freshness and 14 days of audit activity by kind, each with a table of exact values. No traffic or latency charts |
| Sortable, linkable tables | ❔ | ✅ | ArcSyn: device search, status filter, sort order and audit filter live in the URL |
| REST API | ✅ (public, documented) | 🟡 | ArcSyn's API is internal to its UI and agent; contract in `docs/architecture.md` |
| Terraform provider | ✅ | ❌ | |
| Ansible collection | ✅ | ❌ | |
| MCP server | ✅ | ❌ | |
| Dark mode, switchable | ❔ | ✅ | ArcSyn: dark by default; Light, Dark or System |
| Component versions and change log in the console | ❔ | ✅ | ArcSyn: admin **Change log** page with a tab per component, built from this file |
| Configuration versioning | ❔ | ✅ | ArcSyn configs carry a content hash; agents apply only changes |

## 12. Fail-safe behavior

NetBird's sources read do not describe these behaviors, so this section covers ArcSyn's design choices without claiming NetBird lacks them.

| Behavior | ArcSyn |
|---|---|
| Configuration expiry | Agents keep a configuration for at most `ARCSYN_CONFIG_TTL_SECONDS` (default 300) without reaching the registry, then remove the interface |
| No offline restore | `arcsyn-agent up` deletes leftover interfaces at start and applies only fresh state |
| Destination-side enforcement | A quarantined or revoked device is dropped from its peers' configurations, not only its own. Each device's agent admits only the traffic its inbound rules allow |
| Firewall before tunnel | The agent loads its access rules before configuring WireGuard, and removes the interface if they cannot be loaded. Agents that do not report the `firewall` capability get no peers |
| Measured cut-off | Quarantine removed access in 3.7 s with a 3 s refresh in `tests/tunnel.py` |
| Revocation on restart | A revoked agent exits and refuses to restore access after restart |

## Biggest gaps, in suggested order

1. **NAT traversal and relay.** Without them, peers behind NAT cannot connect. This is the largest practical gap.
2. **Windows and macOS tunnels.** The first release target in `docs/architecture.md` is Windows endpoints. The agent builds on Windows (`scripts/build-windows-agent.ps1`) but runs no tunnel there.
3. **External SSO with MFA.** Planned as Entra ID in Milestone 1.
4. **Routes to LANs and split DNS.** Milestone 3.
5. **Event delivery.** The outbox exists; a JetStream worker is Milestone 4.
6. **Posture checks and IdP group sync.** Groups are managed by hand.
7. **License, packaging and a public API.** Needed before others can adopt or automate it.

## Change log

Newest first. Versions 0.1.0 to 0.3.0 were assigned retroactively to the first three commits.

### Backend

- **0.5.0** (2026-12-23): `GET /api/stats` (admin) returns 14 days of audit counts per day by kind, and how many agents checked in within three refresh intervals, longer ago, or never; it feeds the console's Overview. The CSP adds `style-src` with one hashed inline style (TanStack Charts' `<svg>` display style); every other inline style is still refused.
- **0.4.0** (2026-12-23, `4925a08`) **Breaking:** Groups and access rules replace pairwise peering (migration 0005 drops `peerings`; recreate access as rules). `/api/groups`, `/api/groups/{id}/members` and `/api/rules` replace `/api/devices/{id}/peers`. `/api/agent/sync` returns peers only to agents that report the `firewall` capability, and adds `firewall.inbound`. The audit log now records account creation, disable and enable, password resets, sign-ins, lockouts, sign-outs and group and rule changes (`admin_events` with an outbox); `/api/audit` returns both kinds with a `kind` field. The sign-in lockout is stored in the database, so it survives restarts.
- **0.3.0** (2026-12-23, `521c9aa`) **Breaking:** Renamed to ArcSyn. Binary `arcsyn`; environment variables `ARCSYN_*`; credential prefixes `asd_` (device) and `ase_` (enrollment). Existing device credentials stop working: enroll devices again.
- **0.2.0** (2026-12-23, `074a810`): Device credentials issued at enrollment; overlay address allocation on first approval (migration 0004); peerings as the access grant; `/api/agent/sync` desired state with refresh and expiry.
- **0.1.0** (`c398eec`): Device registry with review decisions, revisions and audit log; local accounts with admin and user roles; sessions; sign-in throttling; enrollment keys.

### Frontend

- **0.8.0** (2026-12-23): **Overview** page with TanStack Charts (`@tanstack/charts` 1.6): audit activity per day by kind, devices by status and agent check-in freshness, in the brand palette for both themes, each with a **Show values** table; it loads as its own chunk. Tables move to TanStack Table 9 with a shared sortable `DataTable`: devices (natural name and address order, lifecycle status order), rules and users sort by column, with `aria-sort`. TanStack Router routes validate their search params and prefetch through TanStack Query loaders on hover; device search, status filter and sort, and the audit log's new **Everything / Device changes / Accounts, sign-ins and access** filter, are in the URL, so links and Back keep them. Shared `queryOptions` replace per-page query keys, and opening a page always refetches. The Revision column moves into the review dialog. Router 1.172, Query 5.108.
- **0.7.0** (2026-12-23, `4925a08`): **Access** page for groups and port rules; the review dialog's Groups section replaces Peers. The audit log shows account, sign-in, group and rule events alongside device decisions. The logo's text alternative reads ArcSyn.
- **0.6.0** (2026-12-23, `cff9b99`): Restyled to the ArcSyn brand (`brand/brand.md`): navy header with the reverse logo, full primary logo on sign-in, Space Grotesk headings, Inter text, DM Mono data, brand state colors, navy primary buttons, rust marking the current page and selection, Oxide and Peach focus rings, and the brand favicons. Fonts and logos ship as files under `ui/src/brand/`, so the CSP needs no change. Dark mode is the default, using the brand dark palette; a theme menu in the header and on sign-in switches between Light, Dark and System, remembered per browser and applied before first paint (shadcn/ui Vite pattern). Account states show as labelled pills. Fix: the change log tab bar no longer shows a vertical scrollbar on Windows.
- **0.5.0** (2026-12-23, `004277c`): Change log shows one tab per component, including Project, with only the selected history visible. The version cards open their tab; arrow keys, Home and End move between tabs.
- **0.4.0** (2026-12-23, `6344afc`): **Change log** page for administrators, showing each component's version and history from comparison.md as of the build. The navigation scrolls sideways on phones instead of widening the page.
- **0.3.0** (2026-12-23, `521c9aa`): Renamed to ArcSyn; replaced the stale "Tunnels are disabled" copy.
- **0.2.0** (2026-12-23, `074a810`): Address column; connection details and Peers section in the review dialog. Fix: table rows keyed by device, so a re-sort can no longer open the wrong device's review.
- **0.1.0** (`c398eec`): Sign-in, devices table, review dialog, enrollment keys, audit log, users page, user-role view.

### Agent

- **0.4.0** (2026-12-23, `4925a08`) **Breaking:** Enforces inbound access rules with nftables on the tunnel interface, loaded before WireGuard; fails closed when they cannot be applied. Needs `nft` (the nftables package) on the device. Reports the `firewall` capability, so older agents get no peers from Backend 0.4.0: upgrade agents.
- **0.3.0** (2026-12-23, `521c9aa`) **Breaking:** Renamed `arcsyn-agent`; interface `arcsyn0`; state folder `~/.config/arcsyn`; environment variables `ARCSYN_*`. Enroll again after upgrading.
- **0.2.0** (2026-12-23, `074a810`): Stores the device credential; `up` and `down` run the WireGuard tunnel on Linux and fail closed.
- **0.1.0** (`c398eec`): `enroll` by key, `login` by password, `status`; key pair generated on the device.

### Deployment

- **0.6.0** (2026-12-23): `ARCSYN_BIND` sets the address the registry port is published on (default `127.0.0.1`), so agents on other machines can reach a lab registry. `0.0.0.0` serves plain HTTP to the network: trusted lab networks only.
- **0.5.0** (2026-12-23, `4925a08`): The agent image ships nftables.
- **0.4.0** (2026-12-23, `6344afc`): The image build bundles comparison.md into the console for the change log page.
- **0.3.0** (2026-12-23, `521c9aa`) **Breaking:** Compose project `arcsyn` and database account `arcsyn`; the lab starts empty. Stop the old stack with `docker compose -p mesh-control-lab down`.
- **0.2.0** (2026-12-23, `074a810`): `tunnel` profile with `node-a` and `node-b`; agent image ships iproute2, wireguard-tools and ping.
- **0.1.0** (`c398eec`): Registry and PostgreSQL 18 stack, `agent` and `services` profiles, `lab.py` secret generator.

### Project

- 2026-12-23 (`4925a08`): `scripts/build-windows-agent.ps1` builds `arcsyn-agent.exe` on a Windows machine, checking for Rust and the MSVC build tools first.
- 2026-12-23 (`4925a08`): `tests/tunnel.py` tests port rules end to end: no rule means no access, only the named port opens, ICMP needs its own rule, the reverse direction stays closed. `tests/browser.py` covers the Access page and admin audit entries.
- 2026-12-23 (`4925a08`): AGENTS.md requires that every change worth tracing is recorded in the audit log.
- 2026-12-23 (`cff9b99`): `tests/browser.py` checks the dark default, the theme menu, persistence across a reload and that the theme script loads before the app.
- 2026-12-23 (`cff9b99`): Recaptured `docs/registry.png` with the new styling.
- 2026-12-23 (`004277c`): `tests/browser.py` checks each change log tab, keyboard navigation and the version cards.
- 2026-12-23 (`6344afc`): AGENTS.md defines the change-log entry format the console parses; `tests/browser.py` checks the change log page against comparison.md.
- 2026-12-23 (`6344afc`): Added AGENTS.md rules for versioning and this change log; manifests now report the component versions (the agent has its own `AGENT_VERSION`). No component version change.
- 2026-12-23 (`521c9aa`): Added this comparison with NetBird.
- 2026-12-23 (`074a810`): `tests/tunnel.py` WireGuard acceptance test, run in CI.

## Sources

NetBird facts come from these pages, read on 2026-12-23:

- [NetBird README](https://github.com/netbirdio/netbird)
- [Pricing](https://netbird.io/pricing)
- [Documentation home](https://docs.netbird.io/)
- [Manage network access](https://docs.netbird.io/manage/access-control/manage-network-access)
- [Posture checks](https://docs.netbird.io/manage/access-control/posture-checks)
- [Networks](https://docs.netbird.io/manage/networks)
- [Self-hosted quickstart](https://docs.netbird.io/selfhosted/selfhosted-quickstart)
- [Self-hosted vs Cloud](https://docs.netbird.io/about-netbird/self-hosted-vs-cloud)
- [Setup keys](https://docs.netbird.io/manage/peers/register-machines-using-setup-keys)
- [IdP sync](https://docs.netbird.io/manage/team/idp-sync)
- [Event streaming](https://docs.netbird.io/manage/activity/event-streaming)
- [Self-hosted Enterprise](https://docs.netbird.io/selfhosted/enterprise)
- [NetBird SSH](https://docs.netbird.io/manage/peers/ssh)

Caveats:

- NetBird's README lists some features without tier qualifiers that its docs place in paid tiers, such as traffic events and IdP sync. This chart follows the docs.
- NetBird's posture checks appear under the Cloud Business plan on its pricing page, but the docs do not state a tier.
- Items marked ❔ were not covered by the pages read, including DNS details, IPv6, Rosenpass, API endpoints and configuration-expiry behavior.

ArcSyn facts come from this repository and the results in `docs/verification.md`.
