-- Usage metering per counterparty. The billable unit is a verified action: one ledger record the issuer accepted for
-- that counterparty (allow, confirm or deny), whether the counterparty verified locally and posted the record or asked
-- the hosted verifier. Dry runs (hosted verification with record: false) are counted but are not billable.

create table if not exists warrant.usage (
  counterparty  text not null,
  month         date not null,               -- first day of the month, UTC
  recorded      bigint not null default 0,   -- verified actions (billable)
  allowed       bigint not null default 0,
  confirmed     bigint not null default 0,
  denied        bigint not null default 0,
  hosted        bigint not null default 0,   -- of recorded: how many the hosted verifier decided
  dry_runs      bigint not null default 0,   -- signed hosted checks with record: false (not billable)
  updated_at    timestamptz not null default now(),
  primary key (counterparty, month)
);
alter table warrant.usage enable row level security;
grant all on warrant.usage to service_role;

-- What a counterparty is on. No row means the default: plan 'preview' with the issuer's standard monthly allowance.
create table if not exists warrant.counterparty_plans (
  counterparty  text primary key,
  plan          text not null default 'preview',
  included      bigint,                      -- verified actions a month before any charge; null = the issuer's default
  note          text,
  created_at    timestamptz not null default now()
);
alter table warrant.counterparty_plans enable row level security;
grant all on warrant.counterparty_plans to service_role;

create or replace function warrant.bump_usage(p_counterparty text, p_decision text, p_hosted boolean, p_dry boolean)
returns void language sql security definer set search_path = warrant, pg_temp as $$
  insert into warrant.usage as u (counterparty, month, recorded, allowed, confirmed, denied, hosted, dry_runs)
  values (
    p_counterparty, date_trunc('month', now() at time zone 'utc')::date,
    case when p_dry then 0 else 1 end,
    case when not p_dry and p_decision = 'allow' then 1 else 0 end,
    case when not p_dry and p_decision = 'confirm' then 1 else 0 end,
    case when not p_dry and p_decision = 'deny' then 1 else 0 end,
    case when not p_dry and p_hosted then 1 else 0 end,
    case when p_dry then 1 else 0 end
  )
  on conflict (counterparty, month) do update set
    recorded = u.recorded + excluded.recorded, allowed = u.allowed + excluded.allowed, confirmed = u.confirmed + excluded.confirmed,
    denied = u.denied + excluded.denied, hosted = u.hosted + excluded.hosted, dry_runs = u.dry_runs + excluded.dry_runs, updated_at = now();
$$;
revoke all on function warrant.bump_usage(text, text, boolean, boolean) from public, anon, authenticated;
grant execute on function warrant.bump_usage(text, text, boolean, boolean) to service_role;
