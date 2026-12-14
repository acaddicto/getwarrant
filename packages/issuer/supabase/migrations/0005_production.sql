-- What the issuer needs before real money: sign-in through a real provider, sessions that can be ended,
-- domain proofs that are re-checked, a revocation push channel, and an operator-approved list of counterparty names.

-- An identity root can be an OpenID Connect provider the issuer bridges: the principal signs in there, the issuer
-- checks the provider's id token and vouches for the result with a key of its own (the root's public_key, which the
-- issuer fills in). oidc = { "issuer": "https://accounts.google.com", "client_id": "…" }. label is what the sign-in
-- button says.
alter table warrant.roots add column if not exists oidc jsonb;
alter table warrant.roots add column if not exists label text;

-- A signed-in principal. id is the SHA-256 of the bearer token, so a copy of this table signs nobody in.
create table if not exists warrant.sessions (
  id              text primary key,
  principal_root  text not null,
  principal_sub   text not null,
  level           text not null check (level in ('low','substantial','high')),
  display         text,                       -- what the pages call the person (an email address or a name)
  created_at      timestamptz not null default now(),
  expires_at      timestamptz not null,
  ended_at        timestamptz
);
create index if not exists sessions_principal on warrant.sessions (principal_root, principal_sub);
alter table warrant.sessions enable row level security;
grant all on warrant.sessions to service_role;

-- One-shot values now also cover the nonce of a provider sign-in.
alter table warrant.challenges drop constraint if exists challenges_purpose_check;
alter table warrant.challenges add constraint challenges_purpose_check check (purpose in ('register', 'oidc'));

-- A domain proof is read again once a day. checked_at is the last time the domain was seen to publish the key.
alter table warrant.agent_keys add column if not exists checked_at timestamptz;
alter table warrant.counterparty_keys add column if not exists checked_at timestamptz;
update warrant.agent_keys set checked_at = verified_at where checked_at is null and verified_at is not null;
update warrant.counterparty_keys set checked_at = verified_at where checked_at is null and verified_at is not null;

-- Names with no domain behind them (iata:SQ) are verified by the operator: a row inserted here by hand with
-- approved_by set and verified_at filled in. Such rows are never re-checked against a domain.
alter table warrant.counterparty_keys add column if not exists approved_by text;

-- Where a counterparty wants to be told about revocations the moment they happen.
create table if not exists warrant.counterparty_hooks (
  counterparty  text primary key,
  url           text not null,
  kid           text not null,                -- the key that set it
  created_at    timestamptz not null default now(),
  last_ok_at    timestamptz,
  last_error    text
);
alter table warrant.counterparty_hooks enable row level security;
grant all on warrant.counterparty_hooks to service_role;

-- Which of the principal's keys answered a confirmation (any passkey they hold now, not only the one on the mandate).
alter table warrant.confirmations add column if not exists reply_kid text;
