-- M4.373a: persist a domain-separated key identity for every encrypted alert
-- outbox payload and keep the Worker-only prepare/activate/finalize state.
ALTER TABLE alert_delivery_outbox
  ADD COLUMN key_identity BYTEA NOT NULL DEFAULT ''::bytea;

-- 89-era ciphertext was written by the then-active key. A reserved all-zero
-- marker lets the first 90-era Worker bind those rows atomically while creating
-- the singleton state. It is never accepted by the application as a real key ID.
UPDATE alert_delivery_outbox
SET key_identity=decode(repeat('00',32),'hex')
WHERE octet_length(ciphertext)>0;

ALTER TABLE alert_delivery_outbox
  ADD CONSTRAINT alert_delivery_outbox_key_identity_check CHECK (
    (status IN ('prepared','running','unknown') AND octet_length(key_identity)=32)
    OR
    (status IN ('queued','materializing','accepted','unavailable')
      AND octet_length(key_identity)=0)
  );

CREATE INDEX ix_alert_delivery_outbox_key_expiry
  ON alert_delivery_outbox(key_identity,expires_at,id)
  WHERE octet_length(ciphertext)>0;

CREATE TABLE alert_outbox_key_state (
  singleton             BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
  phase                 TEXT NOT NULL CHECK (phase IN ('active','prepared','activated')),
  active_key_identity   BYTEA NOT NULL CHECK (octet_length(active_key_identity)=32),
  previous_key_identity BYTEA NOT NULL DEFAULT ''::bytea
    CHECK (octet_length(previous_key_identity) IN (0,32)),
  generation            BIGINT NOT NULL DEFAULT 1 CHECK (generation>0),
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
  CHECK (active_key_identity<>decode(repeat('00',32),'hex')),
  CHECK (octet_length(previous_key_identity)=0 OR
         previous_key_identity<>decode(repeat('00',32),'hex')),
  CHECK ((phase='active' AND octet_length(previous_key_identity)=0) OR
         (phase IN ('prepared','activated') AND octet_length(previous_key_identity)=32)),
  CHECK (octet_length(previous_key_identity)=0 OR
         active_key_identity<>previous_key_identity)
);

-- API never receives key identities or payload bytes. Worker may only maintain
-- the singleton and write the identity attached to ciphertext it already owns.
GRANT SELECT (singleton,phase,active_key_identity,previous_key_identity,generation,updated_at)
  ON alert_outbox_key_state TO "sentineledr-worker";
GRANT INSERT (singleton,phase,active_key_identity,previous_key_identity)
  ON alert_outbox_key_state TO "sentineledr-worker";
GRANT UPDATE (phase,active_key_identity,previous_key_identity,generation,updated_at)
  ON alert_outbox_key_state TO "sentineledr-worker";
GRANT SELECT (key_identity) ON alert_delivery_outbox TO "sentineledr-worker";
GRANT INSERT (key_identity) ON alert_delivery_outbox TO "sentineledr-worker";
GRANT UPDATE (key_identity) ON alert_delivery_outbox TO "sentineledr-worker";
