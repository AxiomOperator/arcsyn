-- Enforce audit invariants in the database as well as in the service.
ALTER TABLE audit_events
    ADD CONSTRAINT audit_state_known
        CHECK (state IN ('pending','approved','quarantined','revoked')),
    ADD CONSTRAINT audit_prior_state_known
        CHECK (prior_state IS NULL OR prior_state IN ('pending','approved','quarantined','revoked')),
    ADD CONSTRAINT audit_reason_length
        CHECK (char_length(reason) BETWEEN 1 AND 240);
