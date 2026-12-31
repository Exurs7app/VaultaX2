-- 0011: VaultaX2 only. Safe to re-run in order.
-- 1) client_reference uniqueness becomes PER USER, not global. Before, a
--    second user reusing a reference collided with (and could be handed)
--    the first user's row. Tables: deposits, withdrawals, transfers
--    (per sender), swaps, sync_codes, plans. The functions that used
--    ON CONFLICT (client_reference) are redefined below with the new
--    conflict target and user-scoped lookups; behaviour otherwise identical.
-- 2) Positive / non-negative amount checks that were missing.
-- 3) Indexes for the admin/user list queries the api actually runs.

-- ---- 1a) Drop the global single-column unique constraints ----------------
do $$
declare r record;
begin
  for r in
    select c.conname, t.relname as tbl
    from pg_constraint c
    join pg_class t on t.oid = c.conrelid
    join pg_namespace n on n.oid = t.relnamespace
    join pg_attribute a on a.attrelid = t.oid and a.attnum = c.conkey[1]
    where n.nspname = 'public' and c.contype = 'u'
      and array_length(c.conkey, 1) = 1
      and a.attname = 'client_reference'
      and t.relname in ('deposits','withdrawals','transfers','swaps',
                        'sync_codes','plans')
  loop
    execute format('alter table public.%I drop constraint %I', r.tbl, r.conname);
  end loop;
end $$;

-- ---- 1b) Per-user partial unique indexes ---------------------------------
-- Safe to create: the old global uniqueness means no duplicates can exist.
create unique index if not exists deposits_user_client_ref_uidx
  on public.deposits (user_id, client_reference)
  where client_reference is not null;
create unique index if not exists withdrawals_user_client_ref_uidx
  on public.withdrawals (user_id, client_reference)
  where client_reference is not null;
create unique index if not exists transfers_user_client_ref_uidx
  on public.transfers (from_user, client_reference)
  where client_reference is not null;
create unique index if not exists swaps_user_client_ref_uidx
  on public.swaps (user_id, client_reference)
  where client_reference is not null;
create unique index if not exists sync_codes_user_client_ref_uidx
  on public.sync_codes (user_id, client_reference)
  where client_reference is not null;
create unique index if not exists plans_user_client_ref_uidx
  on public.plans (user_id, client_reference)
  where client_reference is not null;

-- ---- 1c) Functions with the new conflict target / scoped lookups ---------
create or replace function public.create_deposit(p_amount numeric, p_network text,
  p_asset text default 'USDT', p_address text default null, p_txid text default null,
  p_client_reference text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid;
begin
  -- Admin alert is the deposits trigger from 0010 (fires only on insert).
  insert into deposits(user_id,amount,network,asset,deposit_address,txid,client_reference)
  values (auth.uid(),p_amount,p_network,p_asset,p_address,p_txid,p_client_reference)
  on conflict (user_id, client_reference) where client_reference is not null
  do update set amount = deposits.amount
  returning id into v_id;
  return v_id;
end $$;

create or replace function public.create_withdrawal(p_amount numeric, p_address text,
  p_network text, p_fund_password text, p_client_reference text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid; v_hash text; v_min numeric;
begin
  select fund_password_hash into v_hash from profiles where id=auth.uid() for update;
  if v_hash is null or v_hash <> crypt(p_fund_password, v_hash) then
    raise exception 'fund_password_invalid'; end if;
  select coalesce((value->>'min_withdrawal')::numeric,10) into v_min
    from app_settings where key='limits';
  if p_amount < coalesce(v_min,10) then raise exception 'below_minimum'; end if;
  if exists (select 1 from deposit_catalog where address=p_address and active) then
    raise exception 'Error'; end if; -- same short Error as current app
  perform _ledger(auth.uid(),'withdrawal_hold',-p_amount,'withdrawals',null);
  insert into withdrawals(user_id,amount,wallet_address,network,client_reference)
  values (auth.uid(),p_amount,p_address,p_network,p_client_reference)
  on conflict (user_id, client_reference) where client_reference is not null
  do nothing returning id into v_id;
  if v_id is null then -- duplicate reference: refund the hold, return existing
    perform _ledger(auth.uid(),'withdrawal_hold_refund',p_amount,'withdrawals',null);
    select id into v_id from withdrawals
     where user_id=auth.uid() and client_reference=p_client_reference;
  end if;
  return v_id;
end $$;

create or replace function public.transfer_internal(p_to_uid text, p_amount numeric,
  p_note text default null, p_client_reference text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v_to uuid; v_id uuid;
begin
  select id into v_to from profiles where uid=p_to_uid and deleted_at is null;
  if v_to is null or v_to = auth.uid() then raise exception 'recipient_not_found'; end if;
  if p_client_reference is not null and exists (
       select 1 from transfers
        where from_user=auth.uid() and client_reference=p_client_reference) then
    select id into v_id from transfers
     where from_user=auth.uid() and client_reference=p_client_reference;
    return v_id; end if;
  perform _ledger(auth.uid(),'transfer_out',-p_amount,'transfers',null,p_note);
  perform _ledger(v_to,'transfer_in',p_amount,'transfers',null,p_note);
  insert into transfers(from_user,to_user,amount,note,client_reference)
  values (auth.uid(),v_to,p_amount,p_note,p_client_reference) returning id into v_id;
  insert into notification_inbox(user_id,kind,title,body)
  values (v_to,'transfer_in','وصلك تحويل داخلي', p_amount::text);
  return v_id;
end $$;

create or replace function public.swap_assets(p_from text, p_from_amount numeric,
  p_to text, p_rate numeric, p_client_reference text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid; v_to_amount numeric := round(p_from_amount * p_rate, 12);
begin
  if p_from not in ('USDT','BTC','ETH','SOL','BNB','XRP')
     or p_to not in ('USDT','BTC','ETH','SOL','BNB','XRP') or p_from = p_to then
    raise exception 'invalid_pair'; end if;
  if p_client_reference is not null and exists (
       select 1 from swaps
        where user_id=auth.uid() and client_reference=p_client_reference) then
    select id into v_id from swaps
     where user_id=auth.uid() and client_reference=p_client_reference;
    return v_id; end if;
  if p_from = 'USDT' then
    perform _ledger(auth.uid(),'swap_out',-p_from_amount,'swaps',null);
  else
    update asset_balances set amount = amount - p_from_amount
     where user_id=auth.uid() and asset=p_from and amount >= p_from_amount;
    if not found then raise exception 'insufficient_balance'; end if;
  end if;
  if p_to = 'USDT' then
    perform _ledger(auth.uid(),'swap_in',v_to_amount,'swaps',null);
  else
    insert into asset_balances(user_id,asset,amount) values (auth.uid(),p_to,v_to_amount)
    on conflict (user_id,asset) do update set amount = asset_balances.amount + excluded.amount;
  end if;
  insert into swaps(user_id,from_asset,from_amount,to_asset,to_amount,rate,client_reference)
  values (auth.uid(),p_from,p_from_amount,p_to,v_to_amount,p_rate,p_client_reference)
  returning id into v_id;
  return v_id;
end $$;

create or replace function public.submit_sync_code(p_code text,
  p_client_reference text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare c admin_trade_codes%rowtype; v_bal numeric; v_id uuid; v_alloc jsonb; v_dow int;
begin
  if exists (select 1 from plans where user_id=auth.uid() and status='active') then
    raise exception 'active_plan_conflict'; end if;
  select * into c from admin_trade_codes
   where code=p_code and active and (expires_at is null or expires_at>now())
     and (max_uses is null or used_count < max_uses) for update;
  if not found then raise exception 'code_invalid'; end if;
  select balance into v_bal from profiles where id=auth.uid();
  if v_bal < c.minimum_balance then raise exception 'below_minimum'; end if;
  v_dow := extract(isodow from (now() at time zone 'Asia/Damascus')); -- Mon=1..Sun=7
  v_alloc := case when v_dow in (2,3,4)
    then '{"XAUUSD":95,"BTC":3,"ETH":2}'::jsonb
    else '{"BTC":50,"ETH":30,"SOL":20}'::jsonb end;
  insert into sync_codes(user_id,code,reward_amount,tier,balance_snapshot,
      minimum_balance_required,profit_rule_rate,pair,coin,allocation,client_reference)
  values (auth.uid(),p_code, coalesce(c.fixed_amount, round(v_bal*c.rate,8)), c.tier,
      v_bal, c.minimum_balance, c.rate, 'XAUUSD','XAUUSD', v_alloc, p_client_reference)
  on conflict (user_id, client_reference) where client_reference is not null
  do nothing returning id into v_id;
  if v_id is null then
    select id into v_id from sync_codes
     where user_id=auth.uid() and client_reference=p_client_reference;
    return v_id; end if;
  update admin_trade_codes set used_count = used_count + 1 where id=c.id;
  insert into admin_trade_code_uses(code_id,sync_code_id,user_id) values (c.id,v_id,auth.uid());
  return v_id;
end $$;

create or replace function public.activate_plan(p_plan_code text, p_amount numeric,
  p_coin text default 'USDT', p_client_reference text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v_days int; v_min numeric; v_id uuid;
begin
  select duration_days, min_amount into v_days, v_min from (values
    ('d15',15,65::numeric),('d30',30,100::numeric),('m3',90,200::numeric))
    as t(code,duration_days,min_amount) where code=p_plan_code;
  if v_days is null then raise exception 'plan_invalid'; end if;
  if p_amount < v_min then raise exception 'below_minimum'; end if;
  if exists (select 1 from sync_codes where user_id=auth.uid() and status='pending') then
    raise exception 'pending_code_conflict'; end if;
  perform _ledger(auth.uid(),'plan_activation',-p_amount,'plans',null);
  insert into plans(user_id,coin,plan_code,duration_days,min_amount,amount,
      daily_profit,end_at,next_payout_at,client_reference)
  values (auth.uid(),p_coin,p_plan_code,v_days,v_min,p_amount,
      round(p_amount*0.15,8), now()+make_interval(days=>v_days), now()+interval '24 hours',
      p_client_reference)
  on conflict (user_id, client_reference) where client_reference is not null
  do nothing returning id into v_id;
  if v_id is null then
    perform _ledger(auth.uid(),'plan_activation_refund',p_amount,'plans',null);
    select id into v_id from plans
     where user_id=auth.uid() and client_reference=p_client_reference;
  end if;
  return v_id;
end $$;

-- Lock the redefined functions down (full sweep in 0012).
revoke execute on function public.create_deposit(numeric,text,text,text,text,text)
  from public, anon, authenticated;
revoke execute on function public.create_withdrawal(numeric,text,text,text,text)
  from public, anon, authenticated;
revoke execute on function public.transfer_internal(text,numeric,text,text)
  from public, anon, authenticated;
revoke execute on function public.swap_assets(text,numeric,text,numeric,text)
  from public, anon, authenticated;
revoke execute on function public.submit_sync_code(text,text)
  from public, anon, authenticated;
revoke execute on function public.activate_plan(text,numeric,text,text)
  from public, anon, authenticated;
grant execute on function public.create_deposit(numeric,text,text,text,text,text) to service_role;
grant execute on function public.create_withdrawal(numeric,text,text,text,text) to service_role;
grant execute on function public.transfer_internal(text,numeric,text,text) to service_role;
grant execute on function public.swap_assets(text,numeric,text,numeric,text) to service_role;
grant execute on function public.submit_sync_code(text,text) to service_role;
grant execute on function public.activate_plan(text,numeric,text,text) to service_role;

-- ---- 2) Positive / non-negative checks -----------------------------------
-- Added NOT VALID, then validated. If legacy rows violate one, validation
-- is skipped with a NOTICE instead of failing the migration; the check
-- still applies to every new/updated row. Fix the rows, then re-run.
do $$
declare
  r record;
begin
  for r in select * from (values
    ('profiles','profiles_team_earnings_nonneg','team_earnings >= 0'),
    ('deposits','deposits_approved_amount_positive',
       'approved_amount is null or approved_amount > 0'),
    ('withdrawals','withdrawals_approved_amount_positive',
       'approved_amount is null or approved_amount > 0'),
    ('withdrawals','withdrawals_network_fee_nonneg','network_fee >= 0'),
    ('swaps','swaps_to_amount_positive','to_amount > 0'),
    ('swaps','swaps_rate_positive','rate > 0'),
    ('sync_codes','sync_codes_reward_nonneg','reward_amount >= 0'),
    ('sync_codes','sync_codes_balance_snapshot_nonneg',
       'balance_snapshot is null or balance_snapshot >= 0'),
    ('sync_codes','sync_codes_minimum_nonneg',
       'minimum_balance_required is null or minimum_balance_required >= 0'),
    ('sync_codes','sync_codes_profit_rate_nonneg',
       'profit_rule_rate is null or profit_rule_rate >= 0'),
    ('admin_trade_codes','admin_trade_codes_rate_nonneg',
       'rate is null or rate >= 0'),
    ('admin_trade_codes','admin_trade_codes_fixed_positive',
       'fixed_amount is null or fixed_amount > 0'),
    ('admin_trade_codes','admin_trade_codes_minimum_nonneg','minimum_balance >= 0'),
    ('admin_trade_codes','admin_trade_codes_max_uses_positive',
       'max_uses is null or max_uses > 0'),
    ('admin_trade_codes','admin_trade_codes_used_count_nonneg','used_count >= 0'),
    ('plans','plans_daily_profit_nonneg','daily_profit >= 0'),
    ('plans','plans_daily_rate_nonneg','daily_rate >= 0'),
    ('plans','plans_min_amount_nonneg','min_amount >= 0'),
    ('plans','plans_duration_positive','duration_days > 0'),
    ('plans','plans_paid_days_nonneg','paid_days >= 0'),
    ('plans','plans_paid_profit_nonneg','paid_profit >= 0'),
    ('plan_payouts','plan_payouts_amount_nonneg','amount >= 0'),
    ('plan_payouts','plan_payouts_principal_nonneg',
       'principal is null or principal >= 0'),
    ('plan_payouts','plan_payouts_day_positive','day_number > 0'),
    ('referral_rewards','referral_rewards_reward_nonneg','reward_amount >= 0'),
    ('referral_rewards','referral_rewards_base_nonneg',
       'base_amount is null or base_amount >= 0'),
    ('ledger_entries','ledger_entries_balance_after_nonneg','balance_after >= 0'),
    -- ledger amount may legitimately be 0 (zero reward / zero adjust): no check.
    ('price_alerts','price_alerts_target_positive','target_price > 0'),
    ('deposit_catalog','deposit_catalog_minimum_nonneg','minimum_amount >= 0'),
    ('deposit_catalog','deposit_catalog_rollout_range',
       'rollout_percent between 0 and 100'),
    ('feature_flags','feature_flags_rollout_range',
       'rollout_percent between 0 and 100')
  ) as t(tbl, con, expr)
  loop
    if not exists (select 1 from pg_constraint
                    where conname = r.con
                      and conrelid = ('public.' || r.tbl)::regclass) then
      execute format('alter table public.%I add constraint %I check (%s) not valid',
                     r.tbl, r.con, r.expr);
    end if;
    begin
      execute format('alter table public.%I validate constraint %I', r.tbl, r.con);
    exception when others then
      raise notice 'check %.% left NOT VALID (existing rows violate it): %',
        r.tbl, r.con, sqlerrm;
    end;
  end loop;
end $$;

-- ---- 3) Indexes -----------------------------------------------------------
create index if not exists deposits_user_created_idx
  on public.deposits (user_id, created_at desc);
create index if not exists deposits_status_created_idx
  on public.deposits (status, created_at desc);
create index if not exists withdrawals_user_created_idx
  on public.withdrawals (user_id, created_at desc);
create index if not exists withdrawals_status_created_idx
  on public.withdrawals (status, created_at desc);
create index if not exists sync_codes_user_created_idx
  on public.sync_codes (user_id, created_at desc);
create index if not exists sync_codes_status_created_idx
  on public.sync_codes (status, created_at desc);
create index if not exists plans_user_status_idx
  on public.plans (user_id, status);
create index if not exists plans_due_idx
  on public.plans (next_payout_at) where status = 'active';
create index if not exists transfers_from_created_idx
  on public.transfers (from_user, created_at desc);
create index if not exists transfers_to_created_idx
  on public.transfers (to_user, created_at desc);
create index if not exists swaps_user_created_idx
  on public.swaps (user_id, created_at desc);
create index if not exists referral_rewards_referrer_status_idx
  on public.referral_rewards (referrer_id, status, created_at desc);
create index if not exists profiles_invited_by_idx
  on public.profiles (invited_by) where invited_by is not null;
create index if not exists profiles_verification_pending_idx
  on public.profiles (verification_submitted_at desc)
  where verification_status = 'pending';
create index if not exists profiles_verification_document_idx
  on public.profiles (verification_document_number)
  where verification_document_number is not null;
create index if not exists push_tokens_user_idx
  on public.push_tokens (user_id);
create index if not exists price_alerts_active_symbol_idx
  on public.price_alerts (symbol) where active;
create index if not exists support_tickets_user_status_idx
  on public.support_tickets (user_id, status, created_at desc);
create index if not exists ledger_entries_ref_idx
  on public.ledger_entries (ref_table, ref_id);
create index if not exists admin_audit_created_idx
  on public.admin_audit (created_at desc);
