-- User accounts and sessions shared by the admin UI and the agent.
CREATE TABLE users (
    id uuid PRIMARY KEY,
    username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,31}$'),
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('admin','user')),
    disabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
-- Only SHA-256 digests of session tokens are stored.
CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);

-- Devices created without a key wait in 'enrolling' until the agent registers one.
ALTER TABLE devices
    DROP CONSTRAINT devices_state_check,
    ADD CONSTRAINT devices_state_check
        CHECK (state IN ('enrolling','pending','approved','quarantined','revoked')),
    ALTER COLUMN public_key DROP NOT NULL,
    ADD CONSTRAINT devices_key_present
        CHECK (public_key IS NOT NULL OR state IN ('enrolling','revoked')),
    ADD COLUMN owner_id uuid REFERENCES users(id);

ALTER TABLE audit_events
    DROP CONSTRAINT audit_state_known,
    DROP CONSTRAINT audit_prior_state_known,
    ADD CONSTRAINT audit_state_known
        CHECK (state IN ('enrolling','pending','approved','quarantined','revoked')),
    ADD CONSTRAINT audit_prior_state_known
        CHECK (prior_state IS NULL OR prior_state IN ('enrolling','pending','approved','quarantined','revoked'));

-- Single-use enrollment keys, stored as SHA-256 digests.
CREATE TABLE enrollment_keys (
    key_hash bytea PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES devices(id),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX enrollment_keys_device ON enrollment_keys (device_id);
