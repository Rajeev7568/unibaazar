-- Fixes run directly in the Supabase SQL Editor (Nov 2026). Recorded here so the repo matches the database.

-- 1. Listing feed: let approved students see active listings (view runs with owner permissions; only public columns are exposed)
alter view public.listing_feed set (security_invoker = false);

-- 2. Department names: standardise old free-text values
update public.profiles
set dept = case
  when lower(trim(dept)) in ('bjmc', 'jmc', 'b.j.m.c', 'bajmc', 'ba jmc', 'ba-jmc', 'ba.jmc') then 'BJMC'
  when lower(trim(dept)) in ('cse', 'btech', 'b.tech', 'b tech') then 'B.Tech CSE'
  when lower(trim(dept)) in ('bhmct', 'hm') or lower(trim(dept)) like 'hotel man%' then 'BHMCT'
  when lower(trim(dept)) = 'bpt' then 'BPT'
  else dept
end
where lower(trim(dept)) in ('bjmc', 'jmc', 'b.j.m.c', 'bajmc', 'ba jmc', 'ba-jmc', 'ba.jmc',
                            'cse', 'btech', 'b.tech', 'b tech',
                            'bhmct', 'hm', 'bpt')
   or lower(trim(dept)) like 'hotel man%';

-- 3. Remaining "Bajmc" rows
update public.profiles set dept = 'BJMC' where lower(trim(dept)) = 'bajmc';
