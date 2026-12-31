-- 0009: VaultaX2 only (old production untouched). Safe to re-run in order.
-- Missing columns:
--   * KYC identity fields on profiles (front/back paths already existed;
--     the identity data itself had nowhere to live).
--   * rejection_reason on every decidable money record (deposits,
--     withdrawals, sync_codes, referral_rewards) + decided_at where it
--     was missing (withdrawals, sync_codes).
-- decide_* gain an optional p_rejection_reason (default null, so existing
-- Edge Function calls without it keep working unchanged). The reason is
-- stored on the row and shown to the user in the bell notice.
-- NOTE for the api layer (not this migration): submitVerification should
-- also write the verification_* identity fields, and admin decide calls
-- may pass p_rejection_reason. Until then the columns simply stay null.

-- ---- KYC identity fields -------------------------------------------------
alter table public.profiles add column if not exists verification_full_name text;
alter table public.profiles add column if not exists verification_document_type text;
alter table public.profiles add column if not exists verification_document_number text;
alter table public.profiles add column if not exists verification_date_of_birth date;
alter table public.profiles add column if not exists verification_nationality text;
alter table public.profiles add column if not exists verification_country text;
alter table public.profiles add column if not exists verification_selfie_path text;

comment on column public.profiles.verification_full_name is
  'Full legal name as on the identity document (KYC). Null if not provided.';
comment on column public.profiles.verification_document_type is
  'Identity document type, e.g. national_id / passport / driving_licence.';
comment on column public.profiles.verification_document_number is
  'Identity document number (KYC, sensitive: service-role / admin only).';
comment on column public.profiles.verification_date_of_birth is
  'Date of birth from the identity document (KYC, sensitive).';
comment on column public.profiles.verification_selfie_path is
  'Storage kyc bucket path of the selfie image, if collected.';

-- ---- Rejection reason / decision time ------------------------------------
alter table public.deposits         add column if not exists rejection_reason text;
alter table public.withdrawals      add column if not exists rejection_reason text;
alter table public.withdrawals      add column if not exists decided_at timestamptz;
alter table public.sync_codes       add column if not exists rejection_reason text;
alter table public.sync_codes       add column if not exists decided_at timestamptz;
alter table public.referral_rewards add column if not exists rejection_reason text;

-- ---- decide_deposit with rejection reason --------------------------------
-- Drop the old 4-arg signature first: keeping both would make named-arg
-- RPC calls that omit the new parameter ambiguous.
drop function if exists public.decide_deposit(uuid, boolean, numeric, text);
create or replace function public.decide_deposit(p_id uuid, p_approve boolean,
  p_approved_amount numeric default null, p_admin text default 'admin',
  p_rejection_reason text default null) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare d deposits%rowtype; v_amt numeric;
begin
  select * into d from deposits where id=p_id for update;
  if not found then raise exception 'not_found'; end if;
  if d.status <> 'pending' then return 'already_decided'; end if; -- double-pay guard
  if p_approve then
    v_amt := coalesce(p_approved_amount, d.amount);
    update deposits set status='approved', approved_amount=v_amt,
      rejection_reason=null,
      decided_by=p_admin, decided_at=now(), completed_at=now() where id=p_id;
    perform _ledger(d.user_id,'deposit',v_amt,'deposits',p_id::text);
    insert into notification_inbox(user_id,kind,title,body)
    values (d.user_id,'deposit_approved','💰 تم استلام إيداعك ✅', v_amt::text);
    -- referral commission L1/L2 on approved deposit (explicit status, admin confirms)
    insert into referral_rewards(referrer_id,member_id,level,source_kind,source_id,base_amount,reward_amount)
    select p.invited_by, d.user_id, 1,'deposit',p_id::text, v_amt, round(v_amt*0.05,8)
      from profiles p where p.id=d.user_id and p.invited_by is not null
    on conflict do nothing;
    insert into referral_rewards(referrer_id,member_id,level,source_kind,source_id,base_amount,reward_amount)
    select p2.invited_by, d.user_id, 2,'deposit',p_id::text, v_amt, round(v_amt*0.02,8)
      from profiles p join profiles p2 on p2.id=p.invited_by
     where p.id=d.user_id and p2.invited_by is not null
    on conflict do nothing;
  else
    update deposits set status='rejected', rejection_reason=p_rejection_reason,
      decided_by=p_admin, decided_at=now() where id=p_id;
    insert into notification_inbox(user_id,kind,title,body)
    values (d.user_id,'deposit_rejected','تم رفض طلب الإيداع',
            coalesce(p_rejection_reason,''));
  end if;
  insert into admin_audit(admin,action,target,details)
  values (p_admin, case when p_approve then 'deposit_approve' else 'deposit_reject' end,
          p_id::text, jsonb_build_object('amount',v_amt,
                                         'rejection_reason',p_rejection_reason));
  return 'ok';
end $$;

-- ---- decide_withdrawal with rejection reason -----------------------------
drop function if exists public.decide_withdrawal(uuid, boolean, numeric, text);
create or replace function public.decide_withdrawal(p_id uuid, p_approve boolean,
  p_approved_amount numeric default null, p_admin text default 'admin',
  p_rejection_reason text default null) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare w withdrawals%rowtype; v_amt numeric;
begin
  select * into w from withdrawals where id=p_id for update;
  if not found then raise exception 'not_found'; end if;
  if w.status <> 'pending' then return 'already_decided'; end if;
  if p_approve then
    v_amt := coalesce(p_approved_amount, w.amount);
    if v_amt < w.amount then -- settle the difference back
      perform _ledger(w.user_id,'withdrawal_diff_refund', w.amount-v_amt,'withdrawals',p_id::text);
    elsif v_amt > w.amount then
      perform _ledger(w.user_id,'withdrawal_diff_extra', -(v_amt-w.amount),'withdrawals',p_id::text);
    end if;
    update withdrawals set status='completed', approved_amount=v_amt,
      rejection_reason=null,
      balance_effect='applied', decided_by=p_admin,
      decided_at=now(), processed_at=now() where id=p_id;
    insert into notification_inbox(user_id,kind,title,body)
    values (w.user_id,'withdrawal_completed','تم تنفيذ السحب', v_amt::text);
  else
    perform _ledger(w.user_id,'withdrawal_refund', w.amount,'withdrawals',p_id::text);
    update withdrawals set status='rejected', balance_effect='returned',
      rejection_reason=p_rejection_reason,
      decided_by=p_admin, decided_at=now(), processed_at=now() where id=p_id;
    insert into notification_inbox(user_id,kind,title,body)
    values (w.user_id,'withdrawal_rejected','تم رفض طلب السحب',
            coalesce(p_rejection_reason,''));
  end if;
  insert into admin_audit(admin,action,target,details)
  values (p_admin, case when p_approve then 'withdrawal_approve' else 'withdrawal_reject' end,
          p_id::text, jsonb_build_object('amount',v_amt,
                                         'rejection_reason',p_rejection_reason));
  return 'ok';
end $$;

-- ---- decide_sync_code with rejection reason ------------------------------
drop function if exists public.decide_sync_code(uuid, boolean, text);
create or replace function public.decide_sync_code(p_id uuid, p_approve boolean,
  p_admin text default 'admin', p_rejection_reason text default null) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare s sync_codes%rowtype;
begin
  select * into s from sync_codes where id=p_id for update;
  if not found then raise exception 'not_found'; end if;
  if s.status <> 'pending' then return 'already_decided'; end if;
  if p_approve then
    update sync_codes set status='approved', balance_effect='applied',
      rejection_reason=null,
      approved_by=p_admin, applied_at=now(), decided_at=now() where id=p_id;
    perform _ledger(s.user_id,'sync_profit',s.reward_amount,'sync_codes',p_id::text);
    insert into notification_inbox(user_id,kind,title,body)
    values (s.user_id,'sync_profit','📈 تم إيداع ربحك اليومي 💰', s.reward_amount::text);
  else
    update sync_codes set status='rejected', balance_effect='returned',
      rejection_reason=p_rejection_reason,
      approved_by=p_admin, applied_at=now(), decided_at=now() where id=p_id;
    -- No bell on sync rejection (unchanged behaviour); the reason is on
    -- the row for the app/admin to display.
  end if;
  insert into admin_audit(admin,action,target,details) values
    (p_admin, case when p_approve then 'code_approve' else 'code_reject' end, p_id::text,
     jsonb_build_object('rejection_reason',p_rejection_reason));
  return 'ok';
end $$;

-- ---- decide_referral_reward with rejection reason ------------------------
drop function if exists public.decide_referral_reward(uuid, boolean, text);
create or replace function public.decide_referral_reward(p_id uuid, p_approve boolean,
  p_admin text default 'admin', p_rejection_reason text default null) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare r referral_rewards%rowtype;
begin
  select * into r from referral_rewards where id=p_id for update;
  if not found or r.status <> 'pending' then return 'already_decided'; end if;
  if p_approve then
    update referral_rewards set status='approved', rejection_reason=null where id=p_id;
    perform _ledger(r.referrer_id,'referral_reward',r.reward_amount,'referral_rewards',p_id::text);
    update profiles set team_earnings = team_earnings + r.reward_amount where id=r.referrer_id;
  else
    update referral_rewards set status='rejected',
      rejection_reason=p_rejection_reason where id=p_id;
  end if;
  insert into admin_audit(admin,action,target,details)
  values (p_admin, case when p_approve then 'referral_approve' else 'referral_reject' end,
          p_id::text, jsonb_build_object('rejection_reason',p_rejection_reason));
  return 'ok';
end $$;

-- Freshly (re)created functions default to EXECUTE for PUBLIC: lock them
-- down immediately (full sweep in 0012). Only the api Edge Function
-- (service_role) may call decision functions.
revoke execute on function public.decide_deposit(uuid,boolean,numeric,text,text)
  from public, anon, authenticated;
revoke execute on function public.decide_withdrawal(uuid,boolean,numeric,text,text)
  from public, anon, authenticated;
revoke execute on function public.decide_sync_code(uuid,boolean,text,text)
  from public, anon, authenticated;
revoke execute on function public.decide_referral_reward(uuid,boolean,text,text)
  from public, anon, authenticated;
grant execute on function public.decide_deposit(uuid,boolean,numeric,text,text) to service_role;
grant execute on function public.decide_withdrawal(uuid,boolean,numeric,text,text) to service_role;
grant execute on function public.decide_sync_code(uuid,boolean,text,text) to service_role;
grant execute on function public.decide_referral_reward(uuid,boolean,text,text) to service_role;
