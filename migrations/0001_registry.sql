CREATE TABLE devices (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 63),
    public_key text NOT NULL UNIQUE,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','quarantined','revoked')),
    revision integer NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES devices(id),
    revision integer NOT NULL,
    actor text NOT NULL,
    prior_state text,
    state text NOT NULL,
    reason text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(device_id,revision)
);
CREATE INDEX audit_time ON audit_events (occurred_at DESC);
-- Use event_id for downstream deduplication when JetStream delivery is implemented.
CREATE TABLE outbox (
    event_id uuid PRIMARY KEY REFERENCES audit_events(id),
    published_at timestamptz
);
