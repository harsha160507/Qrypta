-- No raw Aadhaar, documents or claim values are stored: only ids, hashes and status.

create table slips (
  id           text primary key,
  type         text not null,
  holder_ed25519 text not null,
  holder_mldsa65 text,
  status_list  text not null,
  status_index integer not null,
  alg          text not null,           -- 'Ed25519' (legacy) or 'Ed25519+ML-DSA-65'
  superseded_by text references slips(id),
  issued_at    timestamptz not null default now(),
  expires_at   timestamptz not null
);

create table status_lists (
  id         text primary key,
  bits       bytea not null,
  next_index integer not null default 0,
  updated_at timestamptz not null default now()
);

create table reissue_nonces (
  nonce      text primary key,
  expires_at timestamptz not null,
  used       boolean not null default false
);

-- Shared fraud log, run by the neutral operator (§7.5). Rows kept ~30 days.
create table verification_events (
  id                bigint generated always as identity primary key,
  slip_fingerprint  text not null,        -- HMAC-SHA-256(slipId), key held by verifiers only
  verifier_id       text not null,
  verifier_category text not null,
  result            text not null,        -- valid | failed_seal | revoked | expired
  geo_hint          text,
  geo_source        text,                 -- verifier_site | device_gps | ip
  via_vpn           boolean default false,
  created_at        timestamptz not null default now()
);
create index on verification_events (slip_fingerprint, created_at);

create table fraud_alerts (
  id               bigint generated always as identity primary key,
  slip_fingerprint text not null,
  score            integer not null,
  rules            jsonb not null,
  created_at       timestamptz not null default now()
);

-- Row level security: the browser only ever has the public (anon/publishable) key,
-- so with no policies it can read or write nothing. Server routes use the service
-- role key, which bypasses RLS.
alter table slips               enable row level security;
alter table status_lists        enable row level security;
alter table reissue_nonces      enable row level security;
alter table verification_events enable row level security;
alter table fraud_alerts        enable row level security;
