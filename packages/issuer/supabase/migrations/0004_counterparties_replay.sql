-- Counterparty keys, one record per signed action, and single-use confirmations.

-- A counterparty signs its ledger records with a key registered here. "verified" means the host in an
-- api:<host> identifier publishes the key at /.well-known/warrant-counterparty.json.
create table if not exists warrant.counterparty_keys (
  kid           text primary key,
  counterparty  text not null,
  public_key    text not null,
  verified_at   timestamptz,
  verified_host text,
  created_at    timestamptz not null default now()
);
create index if not exists counterparty_keys_id on warrant.counterparty_keys (counterparty);
alter table warrant.counterparty_keys enable row level security;
grant all on warrant.counterparty_keys to service_role;

-- A confirmed action may be carried out once.
alter table warrant.confirmations add column if not exists redeemed_at timestamptz;

create index if not exists ledger_action_hash on warrant.ledger (root_id, ((record -> 'action' ->> 'hash')));

-- The append now also refuses a second allow or confirm for an action hash the tree has already recorded. The agent
-- signs only the hash, so without this anyone who has seen one signed action could have it recorded again and use up
-- the principal's allowance. An agent that really means to repeat an action must describe it differently (an
-- idempotency key in the description is enough). A confirm that was declined or timed out may be asked again.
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
  v_action text := p_record -> 'action' ->> 'hash';
begin
  select status, spent, total_limit, exp into v_status, v_spent, v_total, v_exp
    from warrant.mandates where id = p_root_id for update;
  if not found then raise exception 'not_found: root %', p_root_id using errcode = 'P0001'; end if;
  if v_action is not null and p_decision in ('allow', 'confirm') and exists (
    select 1 from warrant.ledger l left join warrant.confirmations c on c.ledger_ref = l.ref
     where l.root_id = p_root_id and l.record -> 'action' ->> 'hash' = v_action
       and (l.decision = 'allow'
            or (l.decision = 'confirm' and (c.ref is null or c.state = 'allow' or (c.state = 'pending' and c.expires_at > now()))))
  ) then
    raise exception 'duplicate_action: % is already recorded for this tree', v_action using errcode = 'P0001';
  end if;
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
