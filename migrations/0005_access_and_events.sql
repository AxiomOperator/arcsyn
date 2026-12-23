-- Groups and port-level access rules replace pairwise peerings.
-- Lab stage: existing peerings are dropped, not converted. Recreate access as rules.
DROP TABLE peerings;

CREATE TABLE device_groups (
    id uuid PRIMARY KEY,
    -- Same shape as device names: a lowercase hostname label.
    name text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 240),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE group_members (
    group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES devices(id),
    added_by text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, device_id)
);
CREATE INDEX group_members_device ON group_members (device_id);

-- Members of source_group may open connections to members of destination_group.
-- Enforced by each destination device's agent; replies are allowed as established traffic.
CREATE TABLE access_rules (
    id uuid PRIMARY KEY,
    source_group uuid NOT NULL REFERENCES device_groups(id),
    destination_group uuid NOT NULL REFERENCES device_groups(id),
    protocol text NOT NULL CHECK (protocol IN ('tcp', 'udp', 'icmp', 'all')),
    -- Canonical list such as "22,443,8000-8100"; empty means every port.
    ports text NOT NULL DEFAULT '' CHECK (ports ~ '^([0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*)?$'),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 240),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT access_rules_ports_need_tcp_or_udp CHECK (protocol IN ('tcp', 'udp') OR ports = ''),
    CONSTRAINT access_rules_unique UNIQUE (source_group, destination_group, protocol, ports)
);
CREATE INDEX access_rules_destination ON access_rules (destination_group);

-- Audit events that are not about one device: accounts, sign-ins, groups and rules.
-- Device history stays in audit_events, with its revision and state.
CREATE TABLE admin_events (
    id uuid PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL CHECK (char_length(actor) BETWEEN 1 AND 64),
    action text NOT NULL CHECK (action ~ '^[a-z_]+\.[a-z_]+$'),
    subject text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 64),
    detail text NOT NULL DEFAULT '' CHECK (char_length(detail) <= 240)
);
CREATE INDEX admin_events_time ON admin_events (occurred_at DESC);
CREATE TABLE admin_outbox (
    event_id uuid PRIMARY KEY REFERENCES admin_events(id),
    published_at timestamptz
);

-- Sign-in attempts per username, so the lockout survives restarts. Rows older than
-- the lockout window are pruned on each attempt.
CREATE TABLE sign_in_attempts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username text NOT NULL,
    attempted_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sign_in_attempts_user ON sign_in_attempts (username, attempted_at);
