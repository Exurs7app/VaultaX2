-- 0010: VaultaX2 only. Safe to re-run in order.
-- Admin deposit alert without needing a seeded "admin" user:
-- create_deposit used to bell profiles where status='admin', but no such
-- profile is seeded (profiles.id FKs auth.users, so a fake admin row
-- cannot just be inserted), so the alert silently went nowhere.
-- Instead: a dedicated admin_alerts table fed by a trigger on deposits
-- INSERT. The trigger fires for every real new deposit row however it was
-- created, never on an idempotent retry (ON CONFLICT update), and is
-- deduped by unique(kind, ref_id). The admin app/api reads this table
-- with service_role; anon/authenticated get nothing (RLS on, no policy,
-- table privileges revoked).
-- NOTE for the api layer (not this migration): expose admin_alerts to the
-- Admin app (list unread / mark read) and/or push from it via fcm-send.
-- User-facing behaviour is unchanged: pressing deposit stays silent for
-- the user; only the admin is alerted.

create table if not exists public.admin_alerts (
  id uuid primary key default gen_random_uuid(),
  kind text not null,               -- e.g. 'deposit_request'
  title text not null,
  body text,
  data jsonb not null default '{}',
  ref_table text,
  ref_id text,                      -- e.g. deposits.id as text
  read_at timestamptz,
  created_at timestamptz not null default now(),
  unique (kind, ref_id)
);
create index if not exists admin_alerts_unread_idx
  on public.admin_alerts (created_at desc) where read_at is null;
create index if not exists admin_alerts_created_idx
  on public.admin_alerts (created_at desc);

alter table public.admin_alerts enable row level security;
-- No policies on purpose: service_role (bypasses RLS) only.
revoke all on table public.admin_alerts from public, anon, authenticated;
grant select, insert, update, delete on table public.admin_alerts to service_role;

create or replace function public._admin_alert_on_deposit() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into admin_alerts(kind, title, body, data, ref_table, ref_id)
  values ('deposit_request', 'طلب إيداع جديد',
          new.amount::text || ' ' || coalesce(new.asset,'USDT'),
          jsonb_build_object('deposit_id', new.id,
                             'user_id', new.user_id,
                             'amount', new.amount,
                             'asset', new.asset,
                             'network', new.network),
          'deposits', new.id::text)
  on conflict (kind, ref_id) do nothing;
  -- Keep the old bell path too, for any real profile marked admin.
  insert into notification_inbox(user_id,kind,title,body,data)
  select id,'admin_alert','طلب إيداع جديد',
         new.amount::text || ' ' || coalesce(new.asset,'USDT'),
         jsonb_build_object('deposit_id', new.id)
  from profiles where status='admin';
  return new;
end $$;
revoke execute on function public._admin_alert_on_deposit()
  from public, anon, authenticated;

drop trigger if exists deposits_admin_alert on public.deposits;
create trigger deposits_admin_alert
  after insert on public.deposits
  for each row execute function public._admin_alert_on_deposit();

-- create_deposit: the trigger now owns the admin alert, so the function
-- no longer inserts the admin bell itself (that also fired on idempotent
-- retries). Everything else identical. 0011 redefines this again with the
-- per-user client_reference conflict target, preserving this behaviour.
create or replace function public.create_deposit(p_amount numeric, p_network text,
  p_asset text default 'USDT', p_address text default null, p_txid text default null,
  p_client_reference text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid;
begin
  insert into deposits(user_id,amount,network,asset,deposit_address,txid,client_reference)
  values (auth.uid(),p_amount,p_network,p_asset,p_address,p_txid,p_client_reference)
  on conflict (client_reference) do update set amount = deposits.amount
  returning id into v_id;
  return v_id;
end $$;
-- CREATE OR REPLACE keeps existing ACLs; lock down explicitly anyway
-- (full sweep in 0012). The api reaches this via svc_create_deposit.
revoke execute on function public.create_deposit(numeric,text,text,text,text,text)
  from public, anon, authenticated;
grant execute on function public.create_deposit(numeric,text,text,text,text,text)
  to service_role;
