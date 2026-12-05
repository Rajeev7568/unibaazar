-- UniBaazar: faculty role + security hardening
-- Run in Supabase: SQL Editor -> New query -> paste -> Run.
--
-- IMPORTANT: I have not seen your existing database. This file assumes the table and column
-- names used by index.html (profiles, listings, reports, listing_feed, status values
-- 'pending' / 'approved' / 'rejected' for profiles and 'active' / 'sold' / 'removed' for listings).
-- Read each step before running it. Take a backup first (Database -> Backups) if the site has real users.

-- ---------------------------------------------------------------------------
-- 1. Faculty role
-- ---------------------------------------------------------------------------
alter table public.profiles
  add column if not exists role text not null default 'student';

alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles
  add constraint profiles_role_check check (role in ('student', 'faculty'));

-- ---------------------------------------------------------------------------
-- 2. New-user trigger: copies sign-up data, never trusts the client for status/admin.
--    Replace the function body ONLY if yours matches these columns; otherwise merge by hand.
--    No email is auto-promoted to admin here (fixes the "sign up first with the admin email" risk).
-- ---------------------------------------------------------------------------
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  r text := case when new.raw_user_meta_data->>'role' = 'faculty' then 'faculty' else 'student' end;
begin
  if new.email !~* '\.(ac\.in|edu\.in|edu)$' and lower(new.email) <> 'admin@example.com' then
    raise exception 'Database error saving new user: college email required';
  end if;

  insert into public.profiles (id, email, name, dept, year, roll_no, phone, role, status, is_admin)
  values (
    new.id,
    lower(new.email),
    left(coalesce(new.raw_user_meta_data->>'name', ''), 80),
    left(coalesce(new.raw_user_meta_data->>'dept', ''), 60),
    left(coalesce(new.raw_user_meta_data->>'year', ''), 40),
    left(coalesce(new.raw_user_meta_data->>'roll_no', ''), 40),
    left(coalesce(new.raw_user_meta_data->>'phone', ''), 15),
    r,
    'pending',
    false
  );
  return new;
end;
$$;

-- If the trigger does not exist yet, create it (if it already exists, this line is skipped).
do $$
begin
  if not exists (select 1 from pg_trigger where tgname = 'on_auth_user_created') then
    create trigger on_auth_user_created
      after insert on auth.users
      for each row execute function public.handle_new_user();
  end if;
end $$;

-- ---------------------------------------------------------------------------
-- 3. Make yourself admin by hand (run once, after you have signed up with this email).
--    The admin account then needs no ID photo and is never set from the browser.
-- ---------------------------------------------------------------------------
update public.profiles
   set is_admin = true, status = 'approved'
 where lower(email) = 'admin@example.com';

-- ---------------------------------------------------------------------------
-- 4. Server-side checks on listings (the browser checks can be bypassed through the API)
-- ---------------------------------------------------------------------------
alter table public.listings drop constraint if exists listings_title_len;
alter table public.listings add constraint listings_title_len
  check (char_length(title) between 4 and 60);

alter table public.listings drop constraint if exists listings_price_range;
alter table public.listings add constraint listings_price_range
  check (price between 1 and 200000);

alter table public.listings drop constraint if exists listings_descr_len;
alter table public.listings add constraint listings_descr_len
  check (descr is null or char_length(descr) <= 300);

-- photo_url must point at YOUR public "photos" bucket, nothing else.
alter table public.listings drop constraint if exists listings_photo_url_own_bucket;
alter table public.listings add constraint listings_photo_url_own_bucket
  check (
    photo_url is null
    or photo_url like 'https://hakyogquylonlibpqjzr.supabase.co/storage/v1/object/public/photos/%'
  );

-- Same scam wording the browser blocks, enforced on the server too.
create or replace function public.block_scam_listing()
returns trigger
language plpgsql
as $$
begin
  if (coalesce(new.title, '') || ' ' || coalesce(new.descr, '')) ~*
     '(advance|token amount|pay (first|before)|gpay first|upi first|send (money|qr)|\motp\M|courier|ship(ping)? to|western union|only whatsapp|book(ing)? amount)' then
    raise exception 'Listings that ask for money before meeting are not allowed.';
  end if;
  return new;
end;
$$;

drop trigger if exists listings_block_scam on public.listings;
create trigger listings_block_scam
  before insert or update of title, descr on public.listings
  for each row execute function public.block_scam_listing();

-- Only approved users may post (students and faculty alike).
-- If you already have an insert policy on listings, keep only one of them.
drop policy if exists "approved users can post" on public.listings;
create policy "approved users can post" on public.listings
  for insert to authenticated
  with check (
    seller_id = auth.uid()
    and exists (select 1 from public.profiles p where p.id = auth.uid() and p.status = 'approved')
  );

-- ---------------------------------------------------------------------------
-- 5. "Three reports hide a listing" enforced in the database (not just the reporter's browser)
--    Uses 'removed' so the existing admin "Restore" button brings it back.
-- ---------------------------------------------------------------------------
create or replace function public.auto_hide_reported()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if (select count(distinct reporter_id) from public.reports where listing_id = new.listing_id) >= 3 then
    update public.listings set status = 'removed'
     where id = new.listing_id and status = 'active';
  end if;
  return new;
end;
$$;

drop trigger if exists reports_auto_hide on public.reports;
create trigger reports_auto_hide
  after insert on public.reports
  for each row execute function public.auto_hide_reported();

-- One report per user per listing (the browser already handles error 23505).
create unique index if not exists reports_one_per_user
  on public.reports (listing_id, reporter_id);

-- ---------------------------------------------------------------------------
-- 6. Public feed with the new seller_role column.
--    COMPARE with your current listing_feed first. If yours has extra logic, add seller_role to it
--    instead of running this block. Never expose email, phone or id_photo here.
-- ---------------------------------------------------------------------------
drop view if exists public.listing_feed;
create view public.listing_feed as
select
  l.id,
  l.seller_id,
  l.title,
  l.price,
  l.cat,
  l.cond,
  l.area,
  l.descr,
  l.photo_url,
  l.status,
  l.created_at,
  p.name  as seller_name,
  p.dept  as seller_dept,
  p.year  as seller_year,
  p.role  as seller_role,
  (select count(*) from public.listings s where s.seller_id = l.seller_id and s.status = 'sold') as seller_sales
from public.listings l
join public.profiles p on p.id = l.seller_id
where l.status in ('active', 'sold')
  and p.status = 'approved';

grant select on public.listing_feed to anon, authenticated;

-- ---------------------------------------------------------------------------
-- 7. Checks you should do by hand in the dashboard (cannot be done safely from here)
-- ---------------------------------------------------------------------------
-- a) Storage -> "ids" bucket must be PRIVATE. "photos" may be public.
-- b) Storage policy on "photos": insert allowed only when (storage.foldername(name))[1] = auth.uid()::text
-- c) Storage policy on "ids":    insert allowed only into your own folder, read only by that user or an admin.
-- d) Functions: seller_phone must check the caller is approved; set_listing_status,
--    set_student_status and admin_stats must check the caller is_admin = true.
--    If you paste those function bodies here I will review them.
