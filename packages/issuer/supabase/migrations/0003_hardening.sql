-- Hardening: agent domain verification, atomic spend and status checks on the ledger, rate limiting.

-- An agent key is "verified" when the did:web host publishes it at /.well-known/warrant-agent.json.
alter table warrant.agent_keys add column if not exists verified_at timestamptz;
alter table warrant.agent_keys add column if not exists verified_host text;

-- Fixed-window request counters for the open endpoints.
create table if not exists warrant.rate_hits (
  key     text not null,
  bucket  timestamptz not null,
  n       int not null default 0,
  primary key (key, bucket)
);
alter table warrant.rate_hits enable row level security;
grant all on warrant.rate_hits to service_role;

create or replace function warrant.rate_hit(p_key text, p_window_s int, p_max int) returns boolean
language plpgsql security definer set search_path = warrant, pg_temp as $$
declare
  v_bucket timestamptz := to_timestamp(floor(extract(epoch from now()) / p_window_s) * p_window_s);
  v_n int;
begin
  insert into warrant.rate_hits (key, bucket, n) values (p_key, v_bucket, 1)
  on conflict (key, bucket) do update set n = warrant.rate_hits.n + 1
  returning n into v_n;
  if random() < 0.02 then delete from warrant.rate_hits where bucket < now() - interval '1 day'; end if;
  return v_n <= p_max;
end $$;
revoke all on function warrant.rate_hit(text, int, int) from public, anon, authenticated;
grant execute on function warrant.rate_hit(text, int, int) to service_role;

-- The append now decides, under the tree lock, whether an allow may still be recorded. Before this the limit was
-- checked by the caller from a status read earlier, so two counterparties verifying at the same moment could both
-- record an allow and take the tree over its total, and an allow could land after a revocation.
create or replace function warrant.append_ledger(
  p_ref text, p_root_id text, p_mandate_id text, p_prev text, p_hash text,
  p_decision text, p_reason text, p_amount bigint, p_counterparty text, p_record jsonb, p_at timestamptz,
  p_bump_spend boolean
) returns bigint
language plpgsql security definer set search_path = warrant, pg_temp as $$
declare
  v_seq bigint;
  v_last_hash text;
  v_status text;
  v_spent bigint;
  v_total bigint;
  v_exp timestamptz;
  v_acting text;
begin
  select status, spent, total_limit, exp into v_status, v_spent, v_total, v_exp
    from warrant.mandates where id = p_root_id for update;
  if not found then raise exception 'not_found: root %', p_root_id using errcode = 'P0001'; end if;
  if p_decision = 'allow' then
    select status into v_acting from warrant.mandates where id = p_mandate_id;
    if v_status <> 'active' or v_acting is distinct from 'active' or v_exp < now() then
      raise exception 'not_active: tree % is %', p_root_id, case when v_exp < now() then 'expired' when v_status <> 'active' then v_status else coalesce(v_acting, 'unknown') end using errcode = 'P0001';
    end if;
    if p_bump_spend and p_amount is not null and v_total is not null and v_spent + p_amount > v_total then
      raise exception 'over_limit: % spent, % asked, % total', v_spent, p_amount, v_total using errcode = 'P0001';
    end if;
  end if;
  select coalesce(max(seq), 0), (select hash from warrant.ledger where root_id = p_root_id order by seq desc limit 1)
    into v_seq, v_last_hash from warrant.ledger where root_id = p_root_id;
  if v_last_hash is distinct from p_prev then
    raise exception 'prev_mismatch: expected %, got %', v_last_hash, p_prev using errcode = 'P0001';
  end if;
  v_seq := v_seq + 1;
  insert into warrant.ledger (ref, root_id, mandate_id, seq, prev, hash, decision, reason, amount, counterparty, record, at)
  values (p_ref, p_root_id, p_mandate_id, v_seq, p_prev, p_hash, p_decision, p_reason, p_amount, p_counterparty, p_record, p_at);
  if p_bump_spend and p_amount is not null then
    update warrant.mandates set spent = spent + p_amount where id = p_root_id;
  end if;
  return v_seq;
end $$;
