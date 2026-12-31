-- 0014: VaultaX2 only. Safe to re-run in order.
-- Schedule the price-alerts Edge Function every minute via pg_cron +
-- pg_net, IF possible without embedding any secret in SQL:
-- the service-role key is read from Supabase Vault at run time
-- (vault.decrypted_secrets, name 'service_role_key'). The cron command
-- stored in cron.job contains only the secret NAME, never its value.
--
-- If the Vault secret does not exist yet, this migration schedules
-- NOTHING (no broken every-minute job) and reports what to do:
--   1) Dashboard SQL editor (value from Settings -> API, never in a file):
--        select vault.create_secret('<service_role key>', 'service_role_key');
--   2) Then re-run this file, or:  select public.svc_schedule_price_alerts();
-- Optionally also store the project URL as Vault secret 'project_url';
-- otherwise the known VaultaX2 project URL below is used.

do $$
begin
  begin
    execute 'create extension if not exists pg_cron';
  exception when others then
    raise notice '0014: pg_cron unavailable: %', sqlerrm;
  end;
  begin
    execute 'create extension if not exists pg_net';
  exception when others then
    raise notice '0014: pg_net unavailable: %', sqlerrm;
  end;
end $$;

create or replace function public.svc_schedule_price_alerts() returns text
language plpgsql security definer set search_path = public, extensions as $$
declare
  v_secret_name text;
  v_url text;
  v_cmd text;
begin
  if not exists (select 1 from pg_extension where extname = 'pg_cron')
     or to_regclass('cron.job') is null then
    return 'not_scheduled: pg_cron extension missing';
  end if;
  if not exists (select 1 from pg_extension where extname = 'pg_net') then
    return 'not_scheduled: pg_net extension missing (enable it in Dashboard -> Database -> Extensions)';
  end if;
  if to_regclass('vault.decrypted_secrets') is null then
    return 'not_scheduled: Vault missing; create secret service_role_key, then re-run 0014';
  end if;

  select name into v_secret_name
  from vault.decrypted_secrets
  where name in ('service_role_key','SUPABASE_SERVICE_ROLE_KEY',
                 'price_alerts_service_role_key')
  order by case name when 'service_role_key' then 0
                     when 'SUPABASE_SERVICE_ROLE_KEY' then 1 else 2 end
  limit 1;
  if v_secret_name is null then
    return 'not_scheduled: Vault secret service_role_key missing; '
           'run select vault.create_secret(''<service_role key>'', ''service_role_key''); '
           'then re-run 0014';
  end if;

  select decrypted_secret into v_url
  from vault.decrypted_secrets
  where name in ('project_url','SUPABASE_URL')
  limit 1;
  v_url := rtrim(coalesce(nullif(v_url,''),
                          'https://eggsfqbttfzhgkkivpfx.supabase.co'), '/')
           || '/functions/v1/price-alerts';

  -- Secret value is fetched from Vault when the job runs, not baked in.
  v_cmd := format(
    'select net.http_post('
    || 'url := %L, '
    || 'headers := jsonb_build_object('
    ||   '''Content-Type'', ''application/json'', '
    ||   '''Authorization'', ''Bearer '' || '
    ||     '(select decrypted_secret from vault.decrypted_secrets where name = %L), '
    ||   '''apikey'', '
    ||     '(select decrypted_secret from vault.decrypted_secrets where name = %L)), '
    || 'body := ''{}''::jsonb, '
    || 'timeout_milliseconds := 25000)',
    v_url, v_secret_name, v_secret_name);

  perform cron.unschedule('vaultax2-price-alerts')
   where exists (select 1 from cron.job where jobname = 'vaultax2-price-alerts');
  perform cron.schedule('vaultax2-price-alerts', '* * * * *', v_cmd);
  return 'scheduled: vaultax2-price-alerts every minute -> ' || v_url
         || ' (key from Vault secret ' || v_secret_name || ')';
end $$;
revoke execute on function public.svc_schedule_price_alerts()
  from public, anon, authenticated;
grant execute on function public.svc_schedule_price_alerts() to service_role;

-- Attempt scheduling now; result text says exactly what is missing if not.
select public.svc_schedule_price_alerts() as price_alerts_cron_status;
