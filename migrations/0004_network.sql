-- Device credentials, overlay addresses and peerings for the first working tunnel.
ALTER TABLE devices
    -- SHA-256 digest of the credential the agent uses to fetch its configuration.
    ADD COLUMN token_hash bytea UNIQUE,
    -- Overlay address, assigned on first approval and never reused.
    ADD COLUMN address text UNIQUE CHECK (address = host(address::inet)),
    -- host:port where peers can reach the device, as reported by its agent.
    ADD COLUMN endpoint text CHECK (char_length(endpoint) <= 261),
    ADD COLUMN last_seen timestamptz;

-- The minimal access grant: two devices see each other only when peered.
CREATE TABLE peerings (
    a uuid NOT NULL REFERENCES devices(id),
    b uuid NOT NULL REFERENCES devices(id),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (a, b),
    CHECK (a < b)
);
CREATE INDEX peerings_b ON peerings (b);
