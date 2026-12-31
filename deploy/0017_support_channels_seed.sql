-- 0017: Seed VaultaX2 support channels with the exact production
-- (Sheets-linked app) values, per owner order: do not change them.
-- Source (read-only): vaultax-release114/app.html constants
--   PLYN_SUPPORT_EMAIL = supportVaulta@proton.me
--   PLYN_SUPPORT_WHATSAPP_DISPLAY = +27 84 752 8303
--   PLYN_SUPPORT_WHATSAPP_NUMBER = 27847528303
-- Safe to re-run: inserts only if the channel is absent, and only
-- restores the exact display text on the matching seeded value.

alter table public.support_channels
  add column if not exists display text;

insert into public.support_channels (kind, label, value, display, active, sort_order)
select 'email', 'البريد الإلكتروني', 'supportVaulta@proton.me',
       'supportVaulta@proton.me', true, 0
where not exists (
  select 1 from public.support_channels
  where kind = 'email' and value = 'supportVaulta@proton.me'
);

insert into public.support_channels (kind, label, value, display, active, sort_order)
select 'whatsapp', 'واتساب', '27847528303', '+27 84 752 8303', true, 1
where not exists (
  select 1 from public.support_channels
  where kind = 'whatsapp' and value = '27847528303'
);

update public.support_channels
   set display = 'supportVaulta@proton.me', active = true
 where kind = 'email' and value = 'supportVaulta@proton.me';

update public.support_channels
   set display = '+27 84 752 8303', active = true
 where kind = 'whatsapp' and value = '27847528303';
