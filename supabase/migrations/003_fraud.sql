-- Phase 6: fraud log. Adds what the rules and the operator dashboard need to the tables
-- from 001. Still pseudonymous: no names, claim values, Aadhaar digits or images.
-- Safe to re-run (if not exists everywhere).

-- Slip issuance time (the sealed body's iat), for the fresh-slip burst rule. Set only when
-- the issuer seal verified, so a forged body cannot invent it.
alter table verification_events add column if not exists issued_at timestamptz;

-- result now also takes bad_holder_proof, bad_disclosure, rejected (the presentation failed
-- on another slip) and error (verifier could not finish).
comment on column verification_events.result is
  'valid | failed_seal | revoked | expired | bad_holder_proof | bad_disclosure | rejected | error';

-- The log row that raised an alert, and its severity. Deleting an event (30-day retention)
-- deletes its alerts too.
alter table fraud_alerts add column if not exists event_id bigint references verification_events (id) on delete cascade;
alter table fraud_alerts add column if not exists severity text not null default 'high';
create index if not exists fraud_alerts_created_at_idx on fraud_alerts (created_at desc);
create index if not exists fraud_alerts_event_id_idx on fraud_alerts (event_id);

-- Retention sweep and the operator's "recent log" list read by time.
create index if not exists verification_events_created_at_idx on verification_events (created_at);
