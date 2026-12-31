-- 0015: VaultaX2 release 115 mandatory floors.
-- APPLY ONLY AFTER VaultaX2.apk (versionCode 115) is uploaded to
-- GitHub Exurs7app/VaultaX2 root, otherwise users get an update prompt
-- pointing at the old 114 file. VaultaX2 only; Sheets production untouched.
insert into public.app_settings(key, value) values
  ('app_update', '{"latest_version":115,"min_version":115,"apk_url":"https://github.com/Exurs7app/VaultaX2/raw/refs/heads/main/VaultaX2.apk"}'::jsonb)
on conflict (key) do update set value = excluded.value;
