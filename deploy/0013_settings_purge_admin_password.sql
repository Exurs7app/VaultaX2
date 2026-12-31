-- 0013: VaultaX2 only. Safe to re-run in order.
-- Purge any adminPassword (and close variants: admin_password,
-- masterPassword, adminPasswordHash, ...) from settings storage:
--   * app_settings rows whose KEY is a password key are deleted;
--   * nested occurrences inside app_settings JSON values are stripped;
--   * same for admin_settings_history (old/new values) and for the
--     set_setting copies kept in admin_audit.details;
--   * a guard trigger stops it being written back via adminSetSettings.
-- The admin password belongs ONLY in Edge Function Secrets
-- (ADMIN_MASTER_PASSWORD_SHA256), never in a table.
-- IMPORTANT: appConfig returned every app_settings row as opsConfig, and
-- public_read_settings used to expose every row, so if an admin password
-- was ever stored here it must be considered leaked and ROTATED (update
-- the Secret). Purging stops future exposure; it cannot un-leak it.
-- NOTE for the api layer (not this migration): appConfig should stop
-- returning all settings as opsConfig, or filter to public keys like
-- the public_read_settings policy in 0012.

-- Recursive JSON scrubber: drops object keys that look like an admin /
-- master password key, at any depth, including inside arrays.
create or replace function public._scrub_sensitive_json(p jsonb) returns jsonb
language plpgsql immutable set search_path = public as $$
declare v jsonb;
begin
  if p is null then return null; end if;
  if jsonb_typeof(p) = 'object' then
    select coalesce(jsonb_object_agg(k, public._scrub_sensitive_json(val)), '{}'::jsonb)
      into v
    from jsonb_each(p) as e(k, val)
    where lower(regexp_replace(k, '[^a-zA-Z0-9]', '', 'g'))
          !~ '(admin.*password|password.*admin|masterpassword)';
    return v;
  elsif jsonb_typeof(p) = 'array' then
    select coalesce(jsonb_agg(public._scrub_sensitive_json(elem)), '[]'::jsonb)
      into v
    from jsonb_array_elements(p) as e(elem);
    return v;
  end if;
  return p;
end $$;
revoke execute on function public._scrub_sensitive_json(jsonb)
  from public, anon, authenticated;

-- ---- Purge existing data ---------------------------------------------------
delete from public.app_settings
 where lower(regexp_replace(key, '[^a-zA-Z0-9]', '', 'g'))
       ~ '(admin.*password|password.*admin|masterpassword)';

update public.app_settings
   set value = public._scrub_sensitive_json(value),
       updated_at = now()
 where value::text ~* '(admin|master)[_ ]?password|password[_ ]?admin';

delete from public.admin_settings_history
 where lower(regexp_replace(key, '[^a-zA-Z0-9]', '', 'g'))
       ~ '(admin.*password|password.*admin|masterpassword)';

update public.admin_settings_history
   set old_value = public._scrub_sensitive_json(old_value),
       new_value = public._scrub_sensitive_json(new_value)
 where old_value::text ~* '(admin|master)[_ ]?password|password[_ ]?admin'
    or new_value::text ~* '(admin|master)[_ ]?password|password[_ ]?admin';

update public.admin_audit
   set details = public._scrub_sensitive_json(details)
 where details::text ~* '(admin|master)[_ ]?password|password[_ ]?admin';

-- ---- Guard: never write it back --------------------------------------------
create or replace function public._guard_app_settings() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if lower(regexp_replace(new.key, '[^a-zA-Z0-9]', '', 'g'))
       ~ '(admin.*password|password.*admin|masterpassword)' then
    raise exception 'sensitive_setting_forbidden';
  end if;
  new.value := public._scrub_sensitive_json(new.value);
  return new;
end $$;
revoke execute on function public._guard_app_settings()
  from public, anon, authenticated;

drop trigger if exists app_settings_guard on public.app_settings;
create trigger app_settings_guard
  before insert or update on public.app_settings
  for each row execute function public._guard_app_settings();

create or replace function public._guard_settings_history() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.old_value := public._scrub_sensitive_json(new.old_value);
  new.new_value := public._scrub_sensitive_json(new.new_value);
  return new;
end $$;
revoke execute on function public._guard_settings_history()
  from public, anon, authenticated;

drop trigger if exists admin_settings_history_guard on public.admin_settings_history;
create trigger admin_settings_history_guard
  before insert or update on public.admin_settings_history
  for each row execute function public._guard_settings_history();
