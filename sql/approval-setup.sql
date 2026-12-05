-- UniBaazar: one-click approval links (run once in Supabase SQL Editor).
-- Stores only a SHA-256 hash of each link token, never the token itself.

create table if not exists public.approval_tokens (
  token_hash text primary key,
  profile_id uuid not null references public.profiles(id) on delete cascade,
  action     text not null check (action in ('approve', 'reject')),
  expires_at timestamptz not null,
  used_at    timestamptz
);

-- Lock the table: no policies means anon/authenticated users cannot read or write it.
-- The Edge Function uses the service role key, which bypasses RLS.
alter table public.approval_tokens enable row level security;

create index if not exists approval_tokens_profile_idx on public.approval_tokens(profile_id);

-- Quick check after the function is live (should return 0 rows once everyone is handled):
-- select p.name, t.action, t.expires_at, t.used_at
-- from public.approval_tokens t join public.profiles p on p.id = t.profile_id
-- order by t.expires_at desc;
