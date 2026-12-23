# Feature comparison: ArcSyn and NetBird

Compares ArcSyn at commit `074a810` (0.1 lab) with NetBird as documented on 2026-12-23. NetBird is a mature, production overlay network. ArcSyn is an early, independent lab build that uses NetBird only as a feature reference (see [architecture](docs/architecture.md)). Read this chart as a gap analysis, not a like-for-like product comparison.

**Legend**

| Mark | Meaning |
|---|---|
| ✅ | Available |
| 🟡 | Partial or limited (see notes) |
| ❌ | Not available |
| 💲 | NetBird paid tier only: Cloud Team/Business, or self-hosted Enterprise license |
| ❔ | Not stated in the NetBird sources read |

The **NetBird** column describes the free, self-hosted Community Edition unless marked 💲. ArcSyn has no paid tiers.

## Summary

| Area | NetBird | ArcSyn 0.1 |
|---|---|---|
| Maturity | Production, many platforms | Lab: synthetic data, disposable hosts |
| Tunnels | Peer-to-peer WireGuard with NAT traversal and relay | WireGuard between Linux peers that can reach each other directly |
| Identity | Embedded local users plus external OIDC IdPs and MFA | Local username and password accounts |
| Access control | Group policies with protocols, ports and posture checks | Device-to-device peering after mandatory approval |
| Networks and DNS | Routes, Networks resources, exit nodes, private DNS | Overlay addresses only |
| Audit | Activity events; streaming 💲 | Transactional audit log with outbox; no streaming |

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
| Public ports needed | TCP 443, UDP 3478 (TCP 80 for redirects) | None for the registry; it publishes loopback only | ArcSyn peers need their WireGuard UDP port (51820) open to each other |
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
| Peer-to-peer mesh | ✅ | ✅ | ArcSyn: only between peered devices |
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
| Sign-in lockout | ❔ | 🟡 | ArcSyn: 5 failures per username block it for 15 minutes; resets on restart |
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
| Default deny | 🟡 | ✅ | NetBird creates a full-mesh "Default" policy and recommends deleting it. ArcSyn approval grants nothing until devices are peered |
| Groups | ✅ | ❌ | |
| Policies between groups | ✅ | ❌ | ArcSyn: pairwise device peering only |
| Protocol and port rules | ✅ | ❌ | ArcSyn peers can reach every port on each other |
| Port ranges | ✅ (v0.48+) | ❌ | |
| Unidirectional rules | ✅ | ❌ | ArcSyn peering is symmetric |
| Posture checks | 🟡 💲 | ❌ | NetBird: client version, OS version, country/region, network range, running process, certificate; pricing lists them under Business |
| Mid-session re-evaluation | ✅ | 🟡 | NetBird posture checks (v0.74+). ArcSyn: state changes reach both peers within one refresh interval |
| EDR / MDM integration | 💲 | ❌ | NetBird: CrowdStrike, SentinelOne, Intune and others |
| Host firewall management | ❔ | ❌ | |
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
| Audit / activity log | ✅ 💲 | ✅ | NetBird pricing lists audit logging from Team. ArcSyn records every device decision, enrollment and peering with its actor |
| Audit written atomically with the change | ❔ | ✅ | ArcSyn: decision, audit event and outbox entry in one transaction |
| Account changes audited | ❔ | 🟡 | ArcSyn logs these to stderr only |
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
| REST API | ✅ (public, documented) | 🟡 | ArcSyn's API is internal to its UI and agent; contract in `docs/architecture.md` |
| Terraform provider | ✅ | ❌ | |
| Ansible collection | ✅ | ❌ | |
| MCP server | ✅ | ❌ | |
| Configuration versioning | ❔ | ✅ | ArcSyn configs carry a content hash; agents apply only changes |

## 12. Fail-safe behavior

NetBird's sources read do not describe these behaviors, so this section covers ArcSyn's design choices without claiming NetBird lacks them.

| Behavior | ArcSyn |
|---|---|
| Configuration expiry | Agents keep a configuration for at most `ARCSYN_CONFIG_TTL_SECONDS` (default 300) without reaching the registry, then remove the interface |
| No offline restore | `arcsyn-agent up` deletes leftover interfaces at start and applies only fresh state |
| Destination-side enforcement | A quarantined or revoked device is dropped from its peers' configurations, not only its own |
| Measured cut-off | Quarantine removed access in 3.7 s with a 3 s refresh in `tests/tunnel.py` |
| Revocation on restart | A revoked agent exits and refuses to restore access after restart |

## Biggest gaps, in suggested order

1. **NAT traversal and relay.** Without them, peers behind NAT cannot connect. This is the largest practical gap.
2. **Port-level policy and groups.** Peering is all-or-nothing between two devices.
3. **Windows and macOS tunnels.** The first release target in `docs/architecture.md` is Windows endpoints.
4. **External SSO with MFA.** Planned as Entra ID in Milestone 1.
5. **Routes to LANs and split DNS.** Milestone 3.
6. **Event delivery.** The outbox exists; a JetStream worker is Milestone 4.
7. **License, packaging and a public API.** Needed before others can adopt or automate it.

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
