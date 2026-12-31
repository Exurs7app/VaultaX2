-- 0016: VaultaX2 referral behaviour with Admin control.
-- Owner decision 2026-12-31: direct inviter only earns 20% of invitee profit
-- (trade codes: manual/recommended/other, and plan payouts). No L2 profit reward.
-- Invitee profit is credited in full first and is never reduced for this reward.
-- Profit reward stays pending until Admin approves (amount editable) or rejects.
-- Deposit: first approved deposit only, paid automatically (unchanged).
-- Safe to re-run. VaultaX2 only; Sheets production untouched.

insert into public.app_settings(key, value)
values ('referral', '{"profit_rate":0.20,"direct_only":true,"l1_rate":0.20,"l2_rate":0,"deposit_l1_rate":0.005,"deposit_l2_rate":0.001}'::jsonb)
on conflict (key) do update set value = excluded.value, updated_at = now();

alter table public.referral_rewards
  add column if not exists decided_at timestamptz;
alter table public.referral_rewards
  add column if not exists decided_by text;

-- Case-insensitive referral-code capture at profile creation.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public, extensions as $$
declare v_inviter uuid; v_ref text;
begin
  v_ref := nullif(trim(new.raw_user_meta_data->>'invited_by'), '');
  select id into v_inviter from profiles
   where upper(referral_code) = upper(coalesce(v_ref, ''))
      or uid = v_ref
      or lower(username) = lower(coalesce(v_ref, ''))
   limit 1;
  insert into profiles(id, username, email, uid, referral_code, invited_by, display_name, email_verified)
  values (new.id,
    coalesce(nullif(new.raw_user_meta_data->>'username',''), split_part(new.email,'@',1)),
    new.email,
    lpad((100000000 + floor(random()*900000000))::bigint::text, 9, '0'),
    upper(substr(md5(random()::text || new.id::text), 1, 8)),
    case when v_inviter = new.id then null else v_inviter end,
    new.raw_user_meta_data->>'display_name',
    new.email_confirmed_at is not null);
  insert into asset_balances(user_id, asset) values (new.id,'USDT') on conflict do nothing;
  return new;
end $$;

-- Deposit decision + first-deposit referral payout.
create or replace function public.decide_deposit(p_id uuid, p_approve boolean,
  p_approved_amount numeric default null, p_admin text default 'admin',
  p_rejection_reason text default null) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  d deposits%rowtype; v_amt numeric; v_first boolean;
  v_l1 uuid; v_l2 uuid; v_reward numeric; v_reward_id uuid;
begin
  select * into d from deposits where id=p_id for update;
  if not found then raise exception 'not_found'; end if;
  if d.status <> 'pending' then return 'already_decided'; end if;
  if p_approve then
    v_amt := coalesce(p_approved_amount, d.amount);
    if v_amt is null or v_amt <= 0 then raise exception 'invalid_amount'; end if;
    v_first := not exists (
      select 1 from deposits
       where user_id=d.user_id and id<>p_id and status='approved')
      and not exists (
      select 1 from referral_rewards
       where member_id=d.user_id and source_kind='deposit');
    update deposits set status='approved', approved_amount=v_amt,
      rejection_reason=null, decided_by=p_admin, decided_at=now(),
      completed_at=now() where id=p_id;
    perform _ledger(d.user_id,'deposit',v_amt,'deposits',p_id::text);
    insert into notification_inbox(user_id,kind,title,body)
    values (d.user_id,'deposit_approved','💰 تم استلام إيداعك ✅', v_amt::text);

    if v_first then
      select invited_by into v_l1 from profiles where id=d.user_id;
      if v_l1 is not null and v_l1 <> d.user_id then
        v_reward := round(v_amt * 0.005, 2);
        if v_reward > 0 then
          insert into referral_rewards(
            referrer_id,member_id,level,source_kind,source_id,base_amount,
            reward_amount,status,note,decided_at,decided_by)
          values (v_l1,d.user_id,1,'deposit',p_id::text,v_amt,v_reward,
            'approved','مكافأة أول إيداع 0.5%',now(),p_admin)
          on conflict do nothing returning id into v_reward_id;
          if v_reward_id is not null then
            perform _ledger(v_l1,'referral_reward',v_reward,
              'referral_rewards',v_reward_id::text);
            update profiles set team_earnings=team_earnings+v_reward where id=v_l1;
            insert into notification_inbox(user_id,kind,title,body)
            values (v_l1,'referral_reward','🎁 وصلك مكافأة إحالة 💰',v_reward::text);
          end if;
        end if;
        select invited_by into v_l2 from profiles where id=v_l1;
        if v_l2 is not null and v_l2 <> d.user_id and v_l2 <> v_l1 then
          v_reward := round(v_amt * 0.001, 2); v_reward_id := null;
          if v_reward > 0 then
            insert into referral_rewards(
              referrer_id,member_id,level,source_kind,source_id,base_amount,
              reward_amount,status,note,decided_at,decided_by)
            values (v_l2,d.user_id,2,'deposit',p_id::text,v_amt,v_reward,
              'approved','مكافأة المستوى الثاني 0.1%',now(),p_admin)
            on conflict do nothing returning id into v_reward_id;
            if v_reward_id is not null then
              perform _ledger(v_l2,'referral_reward',v_reward,
                'referral_rewards',v_reward_id::text);
              update profiles set team_earnings=team_earnings+v_reward where id=v_l2;
              insert into notification_inbox(user_id,kind,title,body)
              values (v_l2,'referral_reward','🎁 وصلك مكافأة إحالة 💰',v_reward::text);
            end if;
          end if;
        end if;
      end if;
    end if;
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

-- Trade-code decision + pending 20% direct-inviter profit reward.
create or replace function public.decide_sync_code(p_id uuid, p_approve boolean,
  p_admin text default 'admin', p_rejection_reason text default null) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  s sync_codes%rowtype; v_l1 uuid; v_reward numeric;
begin
  select * into s from sync_codes where id=p_id for update;
  if not found then raise exception 'not_found'; end if;
  if s.status <> 'pending' then return 'already_decided'; end if;
  if p_approve then
    update sync_codes set status='approved', balance_effect='applied',
      rejection_reason=null, approved_by=p_admin, applied_at=now(),
      decided_at=now() where id=p_id;
    perform _ledger(s.user_id,'sync_profit',s.reward_amount,'sync_codes',p_id::text);
    insert into notification_inbox(user_id,kind,title,body)
    values (s.user_id,'sync_profit','📈 تم إيداع ربحك اليومي 💰', s.reward_amount::text);

    if s.reward_amount > 0 then
      select invited_by into v_l1 from profiles where id=s.user_id;
      if v_l1 is not null and v_l1 <> s.user_id then
        v_reward := round(s.reward_amount * 0.20, 2);
        if v_reward > 0 then
          insert into referral_rewards(
            referrer_id,member_id,level,source_kind,source_id,base_amount,
            reward_amount,status,note)
          values (v_l1,s.user_id,1,'sync_code',p_id::text,s.reward_amount,
            v_reward,'pending','ربح الداعي 20% من ربح كود المدعو — بانتظار موافقة الإدارة')
          on conflict do nothing;
        end if;
      end if;
    end if;
  else
    update sync_codes set status='rejected', balance_effect='returned',
      rejection_reason=p_rejection_reason, approved_by=p_admin,
      applied_at=now(), decided_at=now() where id=p_id;
    update referral_rewards set status='rejected',
      rejection_reason=coalesce(p_rejection_reason,'رفض الكود'),
      decided_at=now(), decided_by=p_admin
     where source_kind='sync_code' and source_id=p_id::text and status='pending';
  end if;
  insert into admin_audit(admin,action,target,details) values
    (p_admin, case when p_approve then 'code_approve' else 'code_reject' end, p_id::text,
     jsonb_build_object('rejection_reason',p_rejection_reason));
  return 'ok';
end $$;


-- Plan payout + pending 20% direct-inviter profit reward.
-- The invitee receives the full daily_profit; the 20% is additional, not deducted.
create or replace function public.pay_due_plans() returns int
language plpgsql security definer set search_path = public, extensions as $$
declare
  p plans%rowtype; v_count int := 0;
  v_payout_id uuid; v_inviter uuid; v_reward numeric;
begin
  for p in select * from plans
            where status='active' and next_payout_at <= now()
            for update skip locked loop
    v_payout_id := null;
    insert into plan_payouts(plan_id,user_id,day_number,scheduled_at,paid_at,
      amount,rate,principal,status,coin)
    values (p.id,p.user_id,p.paid_days+1,p.next_payout_at,now(),
      p.daily_profit,p.daily_rate,p.amount,'completed',p.coin)
    on conflict (plan_id,day_number) do nothing
    returning id into v_payout_id;
    if v_payout_id is not null then
      perform _ledger(p.user_id,'plan_profit',p.daily_profit,'plans',p.id::text);
      insert into notification_inbox(user_id,kind,title,body)
      values (p.user_id,'plan_profit','📈 تم إيداع ربحك اليومي 💰', p.daily_profit::text);
      v_count := v_count + 1;
      if p.daily_profit > 0 then
        select invited_by into v_inviter from profiles where id=p.user_id;
        if v_inviter is not null and v_inviter <> p.user_id then
          v_reward := round(p.daily_profit * 0.20, 2);
          if v_reward > 0 then
            insert into referral_rewards(
              referrer_id,member_id,level,source_kind,source_id,base_amount,
              reward_amount,status,note)
            values (v_inviter,p.user_id,1,'plan_profit',v_payout_id::text,
              p.daily_profit,v_reward,'pending',
              'ربح الداعي 20% من ربح خطة المدعو — بانتظار موافقة الإدارة')
            on conflict do nothing;
          end if;
        end if;
      end if;
    end if;
    update plans set paid_days=paid_days+1,
      paid_profit=paid_profit+p.daily_profit,
      last_payout_at=now(), next_payout_at=next_payout_at+interval '24 hours',
      status = case when paid_days+1 >= duration_days then 'ended' else 'active' end
    where id=p.id;
  end loop;
  update plans set end_reminder_sent_at=now()
   where status='active' and end_reminder_sent_at is null
     and end_at <= now()+interval '24 hours';
  return v_count;
end $$;

-- Admin may edit the pending reward amount before approving.
drop function if exists public.decide_referral_reward(uuid,boolean,text,text);
create or replace function public.decide_referral_reward(p_id uuid, p_approve boolean,
  p_admin text default 'admin', p_rejection_reason text default null,
  p_approved_amount numeric default null) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare r referral_rewards%rowtype; v_amt numeric;
begin
  select * into r from referral_rewards where id=p_id for update;
  if not found or r.status <> 'pending' then return 'already_decided'; end if;
  if p_approve then
    v_amt := round(coalesce(p_approved_amount, r.reward_amount), 2);
    if v_amt is null or v_amt < 0 then raise exception 'invalid_amount'; end if;
    update referral_rewards set status='approved', reward_amount=v_amt,
      rejection_reason=null, decided_at=now(), decided_by=p_admin where id=p_id;
    if v_amt > 0 then
      perform _ledger(r.referrer_id,'referral_reward',v_amt,
        'referral_rewards',p_id::text);
      update profiles set team_earnings=team_earnings+v_amt where id=r.referrer_id;
    end if;
    insert into notification_inbox(user_id,kind,title,body)
    values (r.referrer_id,'referral_reward','🎁 وصلك مكافأة إحالة 💰',v_amt::text);
  else
    update referral_rewards set status='rejected',
      rejection_reason=p_rejection_reason, decided_at=now(),
      decided_by=p_admin where id=p_id;
  end if;
  insert into admin_audit(admin,action,target,details)
  values (p_admin, case when p_approve then 'referral_approve' else 'referral_reject' end,
          p_id::text, jsonb_build_object('amount',v_amt,
                                         'rejection_reason',p_rejection_reason));
  return 'ok';
end $$;

revoke execute on function public.decide_deposit(uuid,boolean,numeric,text,text)
  from public, anon, authenticated;
revoke execute on function public.decide_sync_code(uuid,boolean,text,text)
  from public, anon, authenticated;
revoke execute on function public.decide_referral_reward(uuid,boolean,text,text,numeric)
  from public, anon, authenticated;
revoke execute on function public.pay_due_plans()
  from public, anon, authenticated;
grant execute on function public.decide_deposit(uuid,boolean,numeric,text,text) to service_role;
grant execute on function public.decide_sync_code(uuid,boolean,text,text) to service_role;
grant execute on function public.decide_referral_reward(uuid,boolean,text,text,numeric) to service_role;
grant execute on function public.pay_due_plans() to service_role;
