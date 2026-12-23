# Engineering direction

## Product boundary

Build an independent self-hosted network with a Rust controller, Rust endpoint services and a new administration UI. Use NetBird only as a feature reference. Own the enrollment protocol, configuration model, policy language, storage and UX. Do not import NetBird code or depend on its cloud. Reuse maintained WireGuard implementations and standard identity libraries. Existing NetBird agents would need replacement or side-by-side migration on isolated test hosts.

The first release target is one organization per deployment, Windows endpoints, Linux routing nodes, split DNS and administrator-approved access to a small set of services. This target is a design assumption. Decide tenancy and licensing before public release. A permanent fork or a new cryptographic protocol is unnecessary.

## Where state lives

| Component | Responsibility | Failure behavior |
|---|---|---|
| Rust, Axum, Tokio and SQLx | Enrollment, policy decisions, configuration versions, admin API | Reject changes if durable state is unavailable |
| PostgreSQL 18 | Devices, roles, grants, addresses, routes, approvals, event history and outbox | Authoritative for access decisions. Back up and test restores |
| React, Vite, TypeScript, Tailwind and shadcn/ui | Administrative workflows and accessible controls | Show stale revisions and require a fresh review |
| TanStack Router, Query, Table and Charts | Navigation and URL state, server state, sortable tables and the Overview charts | Never infer a successful decision after a failed request |
| Entra ID via OIDC | Human sign-in, app roles and identity lifecycle | Reject invalid sessions or tokens |
| NATS JetStream | Versioned event delivery and controller notifications | Backlog remains in PostgreSQL during an outage |
| Valkey | Ephemeral presence, response caches and rate-limit counters | No cached elevation. Fall back to durable data or deny |
| ClickHouse | Connection statistics, operational trends and reporting | Analytics outages do not halt tunnels or approvals |
| Docker Compose | Repeatable lab and single-host deployment | Multiple containers on one host do not provide host redundancy |

Only the registry and its database are wired together today. Keep the Rust controller modular until separate scaling or privilege requirements justify another service. Isolate privileged endpoint operations from the unprivileged HTTP process.

## Current HTTP contract

Registry operations require a bearer session token from POST /api/login. The console and the agent use the same accounts. Device and account administration need the admin role; the user role may enroll devices and list its own. Unknown paths under /api return 404 and never fall through to the UI. Unknown fields in mutation bodies are rejected. Every response carries a restrictive Content-Security-Policy (scripts, styles and fonts from the origin only; the one inline style allowed is a hashed attribute TanStack Charts sets on its `<svg>`), `X-Frame-Options: DENY`, `nosniff` and `no-referrer`. A revision is per device. It does not establish ordering across devices.

| Method and path | Request | Response |
|---|---|---|
| GET /healthz | None | Process liveness only |
| POST /api/login | username, password | token, expires_at, user. 401 on bad credentials, 429 after more than 5 attempts for the username in 15 minutes (kept across restarts) |
| POST /api/logout | Session | 204 |
| GET /api/me | Session | username and role |
| GET /api/me/devices | Session | Devices the account enrolled from the agent |
| POST /api/enroll | public_key, and either enrollment_key or (session and name) | 201 pending device and its device_token, shown once. 401 for an invalid, used or expired key |
| POST /api/agent/sync | Device credential. Optional endpoint (host:port), capabilities | Desired state: device, version, refresh_seconds, expires_in_seconds, interface (address, only when approved), peers (approved devices a rule connects to this one, in either direction) and firewall.inbound (for each rule whose destination group includes this device: source addresses, protocol, ports). Peers and rules only when capabilities include `firewall`. Records last_seen and endpoint |
| GET /api/devices | Admin | Devices with identifiers, names, public keys, states, revisions and owners |
| POST /api/devices | Admin. name, optional public_key | Without a key: 201 enrolling, plus enrollment_key and expires_at. With a key: 201 pending. 409 names the duplicate field |
| POST /api/devices/{id}/enrollment-key | Admin | New key for an enrolling device; cancels the previous one. 409 otherwise |
| POST /api/devices/{id}/decisions | Admin. revision, state, reason | Updated record or 409 on stale or invalid transition. First approval assigns an overlay address; 409 when the prefix is full |
| GET, POST /api/groups | Admin. name, optional description | Groups with members; 201 on create. 409 for a duplicate name |
| DELETE /api/groups/{id} | Admin | 204. 409 while a rule uses it. Each member gets a new revision and audit entry |
| POST /api/groups/{id}/members | Admin. device | Updated group, 201. 409 for revoked devices or existing members. The device gets a new revision and audit entry |
| DELETE /api/groups/{id}/members/{device} | Admin | 204, or 404 when not a member. The device gets a new revision and audit entry |
| GET, POST /api/rules | Admin. source_group, destination_group, protocol (tcp, udp, icmp, all), optional ports, description | Rules; 201 on create. Ports such as "22, 443, 8000-8100", only for TCP and UDP, stored sorted and merged. 409 for a duplicate |
| DELETE /api/rules/{id} | Admin | 204, or 404 |
| GET /api/audit | Admin | Latest 200 committed events, newest first. `kind: device` entries carry state and reason; `kind: admin` entries carry action, subject and detail |
| GET /api/stats | Admin | `days` (14), `online_window_seconds`, `activity`: one entry per UTC day, oldest first, counting `device_changes`, `access_changes`, `account_changes`, `sign_ins` and `failed_sign_ins`; `agents`: `online`, `stale` and `never` among keyed, unrevoked devices |
| GET, POST /api/users | Admin. username, password, role | Account list; 201 on create |
| POST /api/users/{id} | Admin. disabled and/or password | Updated account. Ends its other sessions. 409 when disabling yourself |

Devices created without a key start enrolling; only enrollment moves them to pending, and they may be revoked. Pending devices may be approved or revoked. Approved devices may be quarantined or revoked. Quarantined devices may be reapproved or revoked. Revoked records are terminal. Access rules are the policy grant: an approved device receives as peers only approved devices a rule connects it to, and its agent drops tunnel traffic that no rule names as inbound to it. Agents that do not report the `firewall` capability get no peers, so an agent that cannot enforce rules is never given access.

## Milestone 1 · Identity and enrollment

1. Replace the shared lab token with an Entra confidential web application and server-managed sessions. Use authorization code with PKCE and a tenant-specific issuer. Validate issuer, audience, signature, expiry, state and nonce using maintained libraries. Store tokens on the server. Protect session cookies and state-changing requests against CSRF. Keep any local test mode in a separate deployment profile.
2. Persist tenant and object IDs for each actor. Separate viewer, reviewer and network administrator roles. Test denied access, removed roles, logout, wrong-tenant tokens and key rotation. Keep a redacted audit trail of denied operations.
3. Implement short-lived, single-use registration grants bound to intended device roles. The agent creates its own credentials locally. Bind the device identity to a public WireGuard key through authenticated enrollment. Test proof of possession using an established tunnel handshake in a restricted enrollment network before granting operational access. Keep device identity separate from human sessions.
4. Treat preexisting lab records as disposable. Never migrate synthetic keys or shared-token approvals into production.

## Milestone 2 · First working tunnel

Use two disposable Linux VMs. Have the controller issue versioned desired state over an authenticated channel. Use the OS WireGuard interface and restrict each peer to its assigned overlay address. Permit only a single test service. Add a Windows service using a supported WireGuard integration after Linux interoperability passes. Restrict local control of that service to authorized principals.

The acceptance test has five steps.

1. A pending device receives no operational peer configuration. Verify that the destination also rejects it.
2. An approved device without a policy grant still has no access.
3. Grant one TCP service. Confirm that it works and an unrelated port remains inaccessible. Apply host firewall rules for ports and protocols alongside WireGuard address selection.
4. Quarantine the device and measure when the destination removes its access, including existing sessions. Test missed updates, partitioned peers and rollback attempts. Define an explicit configuration expiry window and measure the maximum stale-access period before production.
5. Revoke the key, restart both hosts and verify that an old configuration cannot restore access. Require a fresh enrollment and review for a replacement key.

## Milestone 3 · Routing and remote access

- Start with an isolated test prefix and a test DNS zone. Reject overlapping prefixes until an explicit precedence and ownership policy exists. Do not advertise live district routes during the lab.
- Test two Linux routers before expanding to four. Probe the path to the destination service as well as agent health. Include hysteresis to prevent route flapping. Document SNAT versus return routes and client source attribution.
- Add split DNS and Windows service startup before interactive login. Test network transitions, sleep, resume, logout and DNS recovery after disconnect.
- Implement direct path discovery with maintained NAT traversal libraries. Add an authenticated relay that transports encrypted packets when UDP paths fail. Test cellular hotspot, restrictive NAT and independent loss of a relay or the controller. Record direct versus relayed time, packet loss and reconnection time.

## Milestone 4 · Event delivery and operations

Use a transactional outbox worker to publish audit events under a versioned subject such as arcsyn.audit.v1.device. Set the message ID from the event UUID and mark delivery only after a broker acknowledgment. Handle duplicates and replay in each consumer. Consumers should track device revisions, detect gaps and reconcile against the authoritative record. Export selected events to Graylog. Keep traffic flow metadata separate from administrative actions. A controller cannot observe direct traffic by itself. Collect minimal authorized flow metadata at agents or gateways, set a retention policy, and exclude payloads and credentials.

Before production, isolate migration and runtime database roles, protect audit history from updates, pin images, test restore and upgrade paths, and verify behavior during dependency outages. Document separate objectives for gateway failover, controller recovery and configuration expiry.

## Primary implementation references

- [WireGuard embedding options](https://www.wireguard.com/embedding/)
- [Microsoft identity platform authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow)
- [Microsoft access token validation](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)
- [NATS JetStream consumers](https://docs.nats.io/nats-concepts/jetstream/consumers)
- [PostgreSQL official container](https://hub.docker.com/_/postgres)
