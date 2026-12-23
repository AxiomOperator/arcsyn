# Agent instructions for ArcSyn

## Keep comparison.md current with every change

Every change to this repository must update [comparison.md](comparison.md) in the same commit:

1. **Version table.** Bump the version of each component the change touches, and only those.
2. **Change log.** Add an entry under each affected component: the new version, the date (YYYY-MM-DD), and short notes on what changed and why. Write breaking changes and the upgrade step a user must take explicitly.
3. **Feature chart.** When a capability is added, removed or changes limits, update its rows in the comparison tables, the Summary and **Biggest gaps**.
4. Changes outside every component (tests, CI, docs only) get a note under **Project**, without a version bump.

## Record everything worth tracing in the audit log

Every change an operator could later need to trace must appear in the audit log, written in the same transaction as the change, with who made it. This covers device decisions and lifecycle, access changes (groups, rules and memberships), account changes, sign-ins, lockouts and sign-outs, and any new capability that changes who can reach what or who can do what.

- Device history goes in `audit_events` through `devices::record`, giving the device a new revision.
- Everything else goes in `admin_events` through `events::admin_event`, with a `noun.verb` action, the subject's name and a short detail.
- Add a label for each new action to `actionLabels` in `ui/src/main.tsx`, and a test that the event is recorded.
- Never record secrets: passwords, tokens and enrollment keys stay out of the log. Do not record attacker-chosen text that matches nothing, such as unknown usernames.
- Reads and the agent's routine `/api/agent/sync` check-ins are not audited; the device's last-seen time covers them.

## Components

Each component is versioned independently. Its version must match its manifest:

| Component | Covers | Version lives in |
|---|---|---|
| Backend | Registry server and API: `src/main.rs`, `src/auth.rs`, `src/devices.rs`, `src/network.rs`, `migrations/` | `Cargo.toml` `version`, and the `arcsyn` entry in `Cargo.lock` |
| Frontend | Admin console: `ui/` | `ui/package.json` `version`, and both `arcsyn-admin` entries in `ui/package-lock.json` |
| Agent | Device client: `src/bin/arcsyn-agent.rs`, `src/agent/` | `AGENT_VERSION` in `src/bin/arcsyn-agent.rs` (shown by `arcsyn-agent --version`) |
| Deployment | `Dockerfile`, `compose.yaml`, `lab.py` | comparison.md only |

A new app or component gets its own row here, a row in the comparison.md version table and its own change-log section, starting at 0.1.0.

## Change-log entry format

The admin console's **Change log** page is built from comparison.md (`ui/src/changelog.ts`), so keep to this format:

- `## Versions` holds a table whose rows are `| Component | x.y.z | Covers |`.
- `## Change log` has one `### Component` heading per component, named exactly as in the Versions table, plus `### Project`.
- Entries are single-line bullets, newest first:
  - Component: `- **x.y.z** (YYYY-MM-DD, `commit`): notes`. Add `**Breaking:**` before the notes for incompatible changes. Leave the commit out until it exists.
  - Project: `- YYYY-MM-DD (`commit`): notes`.
- Notes may use `code`, **bold** and links. Other Markdown is shown as plain text.

After changing comparison.md, check the page still shows every component. `tests/browser.py` does this.

## Version numbers: major.minor.bugfix

- **major**: an incompatible change: an API, CLI, configuration, data or wire-format change that needs action from users, operators or other components.
- **minor**: a new capability that stays compatible.
- **bugfix**: fixes only, with no new capability and no incompatibility.

Bumping one part resets the parts after it to 0, so 0.4.2 becomes 0.5.0. While a component's major version is 0, the lab stage, an incompatible change bumps **minor** instead and its change-log entry is marked **Breaking**. 1.0.0 is reserved for the first production release.

Bump each component at most once per commit. Uncommitted work collects under the next version.
