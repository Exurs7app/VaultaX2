-- 0012: VaultaX2 only. Safe to re-run in order (after 0001-0011).
-- Security lockdown:
--  1) EXECUTE revoked from public/anon/authenticated on every internal /
--     financial SECURITY DEFINER function. Before this, Postgres defaults
--     left them callable by anyone with the anon key via PostgREST RPC:
--     _ledger (credit any user), decide_* / admin_adjust_balance (approve
--     own deposit, mint balance), swap_assets (caller-chosen rate), etc.
--     The api Edge Function calls them as service_role, and svc_* wrappers
--     call the inner functions as owner, so nothing legitimate breaks.
--  2) RLS enabled on EVERY public table (11 sensitive tables had none:
--     admin_*, auth_events, login_codes, push_log/schedules,
--     scheduled_push, admin_trade_code_uses, ...). No policy = no access
--     for anon/authenticated; service_role bypasses RLS as before.
--  3) own_profile_update can no longer touch balance/banned/etc:
--     column-level UPDATE grant (display_name, language, avatar only)
--     plus a guard trigger as defence in depth. Direct SELECT of
--     fund_password_hash / document number is also removed.
--  4) app_settings public read narrowed to known public config keys
--     (was: every row, to everyone).
--  5) Secure defaults for future functions/tables created by postgres.

-- ---- 1) Revoke EXECUTE on all SECURITY DEFINER functions in public -------
-- Catch-all first (covers anything added later), explicit grants after.
do $$
declare r record;
begin
  for r in
    select p.proname, pg_get_function_identity_arguments(p.oid) as args
    from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public' and p.prosecdef
  loop
    execute format('revoke execute on function public.%I(%s) from public, anon, authenticated',
                   r.proname, r.args);
  end loop;
end $$;

-- Only these are called directly by the api Edge Function as service_role.
-- (Inner functions like _ledger/create_*/set_fund_password are reached
-- through svc_* wrappers running as owner and need no grant at all;
-- trigger functions and cron targets run as owner too.)
do $$
declare sig text;
begin
  foreach sig in array array[
    'public.decide_deposit(uuid,boolean,numeric,text,text)',
    'public.decide_withdrawal(uuid,boolean,numeric,text,text)',
    'public.decide_sync_code(uuid,boolean,text,text)',
    'public.decide_referral_reward(uuid,boolean,text,text)',
    'public.admin_adjust_balance(uuid,numeric,text,text)',
    'public.pay_due_plans()',
    'public.process_scheduled_push()',
    'public.svc_create_deposit(uuid,numeric,text,text,text,text,text)',
    'public.svc_create_withdrawal(uuid,numeric,text,text,text,text)',
    'public.svc_cancel_withdrawal(uuid,uuid)',
    'public.svc_transfer_internal(uuid,text,numeric,text,text)',
    'public.svc_swap_assets(uuid,text,numeric,text,numeric,text)',
    'public.svc_submit_sync_code(uuid,text,text)',
    'public.svc_activate_plan(uuid,text,numeric,text,text)',
    'public.svc_set_fund_password(uuid,text)',
    'public.svc_db_stats()',
    'public.svc_db_cleanup(int,boolean)'
  ] loop
    if to_regprocedure(sig) is not null then
      execute format('grant execute on function %s to service_role', sig);
    else
      raise notice '0012: function % not found, grant skipped', sig;
    end if;
  end loop;
end $$;

-- ---- 2) RLS on every public table + no direct writes ---------------------
do $$
declare r record;
begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', r.tablename);
    -- All writes go through service_role / SECURITY DEFINER RPCs.
    -- (RLS already denied these: there are no write policies except
    -- own_profile_update, re-granted narrowly below.)
    execute format('revoke insert, update, delete, truncate, references, trigger '
                   'on table public.%I from public, anon, authenticated', r.tablename);
  end loop;
end $$;

-- Sensitive tables: no SELECT for anon/authenticated either (RLS with no
-- policy already denies; revoke the privilege too). service_role keeps
-- full access for the api/admin.
do $$
declare t text;
begin
  foreach t in array array[
    'admin_alerts','admin_audit','admin_campaign_log','admin_settings_history',
    'admin_tasks','admin_trade_codes','admin_trade_code_uses','admin_user_notes',
    'auth_events','login_codes','push_log','push_schedules','push_templates',
    'scheduled_push'
  ] loop
    if to_regclass('public.' || t) is not null then
      execute format('revoke all on table public.%I from public, anon, authenticated', t);
      execute format('grant select, insert, update, delete on table public.%I to service_role', t);
    end if;
  end loop;
end $$;

-- ---- 3) own_profile_update: safe columns only ----------------------------
drop policy if exists own_profile_update on public.profiles;
create policy own_profile_update on public.profiles
  for update to authenticated
  using (id = auth.uid())
  with check (id = auth.uid());

revoke update on table public.profiles from public, anon, authenticated;
grant update (display_name, language, avatar_path, avatar_url)
  on table public.profiles to authenticated;

-- Own-row SELECT stays (own_profile policy), minus secrets: the fund
-- password hash and identity document number/date of birth are
-- service-role only. Requires 0005 (avatar_url), 0008, 0009 columns.
revoke select on table public.profiles from public, anon, authenticated;
grant select (
  id, username, display_name, email, uid, referral_code, invited_by,
  balance, team_earnings, status, banned, deleted_at, terms_accepted_at,
  email_verified, verification_status, verification_note,
  verification_reject_reason, verification_reference,
  verification_front_path, verification_back_path, verified_at,
  verification_decided_at, verification_submitted_at,
  verification_full_name, verification_document_type,
  verification_nationality, verification_country, verification_selfie_path,
  avatar_path, avatar_url, two_factor_enabled, language,
  created_at, last_login_at
) on table public.profiles to authenticated;

-- Defence in depth: even if a future grant/policy loosens column access,
-- a direct anon/authenticated UPDATE still cannot change protected fields.
-- SECURITY INVOKER on purpose: current_user must reflect the caller
-- (authenticated for a direct PostgREST update; service_role for the api;
-- owner postgres inside SECURITY DEFINER functions like _ledger updating
-- balance or svc_set_fund_password, which must stay unaffected).
-- A SECURITY DEFINER guard would see current_user = owner always and
-- never fire (caught in local testing).
create or replace function public._guard_profile_update() returns trigger
language plpgsql security invoker set search_path = public as $$
begin
  if current_user in ('anon', 'authenticated') then
    if new.id is distinct from old.id
       or new.username is distinct from old.username
       or new.email is distinct from old.email
       or new.uid is distinct from old.uid
       or new.referral_code is distinct from old.referral_code
       or new.invited_by is distinct from old.invited_by
       or new.balance is distinct from old.balance
       or new.team_earnings is distinct from old.team_earnings
       or new.status is distinct from old.status
       or new.banned is distinct from old.banned
       or new.deleted_at is distinct from old.deleted_at
       or new.email_verified is distinct from old.email_verified
       or new.verification_status is distinct from old.verification_status
       or new.verification_note is distinct from old.verification_note
       or new.verification_reject_reason is distinct from old.verification_reject_reason
       or new.verification_reference is distinct from old.verification_reference
       or new.verification_front_path is distinct from old.verification_front_path
       or new.verification_back_path is distinct from old.verification_back_path
       or new.verification_full_name is distinct from old.verification_full_name
       or new.verification_document_type is distinct from old.verification_document_type
       or new.verification_document_number is distinct from old.verification_document_number
       or new.verification_date_of_birth is distinct from old.verification_date_of_birth
       or new.verification_nationality is distinct from old.verification_nationality
       or new.verification_country is distinct from old.verification_country
       or new.verification_selfie_path is distinct from old.verification_selfie_path
       or new.verification_submitted_at is distinct from old.verification_submitted_at
       or new.verified_at is distinct from old.verified_at
       or new.verification_decided_at is distinct from old.verification_decided_at
       or new.fund_password_hash is distinct from old.fund_password_hash
       or new.created_at is distinct from old.created_at
       or new.last_login_at is distinct from old.last_login_at
    then
      raise exception 'profile_field_forbidden';
    end if;
  end if;
  return new;
end $$;
revoke execute on function public._guard_profile_update()
  from public, anon, authenticated;

drop trigger if exists profiles_guard_update on public.profiles;
create trigger profiles_guard_update
  before update on public.profiles
  for each row execute function public._guard_profile_update();

-- ---- 4) app_settings: public read only for known public config -----------
drop policy if exists public_read_settings on public.app_settings;
create policy public_read_settings on public.app_settings
  for select to anon, authenticated
  using (key in ('limits','plans','sync_codes','app_update','referral'));

-- ---- 5) Secure defaults for future objects (created by postgres) ---------
alter default privileges for role postgres in schema public
  revoke execute on functions from public, anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on tables from anon, authenticated;
alter default privileges for role postgres in schema public
  grant select, insert, update, delete on tables to service_role;
-- NOTE: future tables still need RLS enabled explicitly in their migration;
-- default privileges cannot do that.
