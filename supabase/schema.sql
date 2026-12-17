-- Secret Santa schema for Supabase (Postgres).
-- Run once in the Supabase dashboard: SQL Editor -> New query -> paste -> Run.
-- Row level security is on for every table with no policies, so the public
-- (anon) key can read nothing. Only the server, using the secret key, can.

create table if not exists otp_codes (
  email_key  text primary key,
  hash       text not null,
  tries      int  not null default 0,
  expires_at timestamptz not null
);

create table if not exists rate_limits (
  key      text primary key,
  count    int  not null,
  reset_at timestamptz not null
);

create table if not exists events (
  id         text primary key,
  org_key    text not null,
  data       jsonb not null,          -- name, budget, date, note, org email, people [{name,email}]
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists events_org_key on events (org_key);

create table if not exists matches (
  event_id  text not null references events (id) on delete cascade,
  email_key text not null,
  sealed    text not null,            -- AES-256-GCM encrypted {giver, receiver}
  seen_at   timestamptz,
  primary key (event_id, email_key)
);

create table if not exists members (
  email_key text not null,
  event_id  text not null references events (id) on delete cascade,
  primary key (email_key, event_id)
);

alter table otp_codes   enable row level security;
alter table rate_limits enable row level security;
alter table events      enable row level security;
alter table matches     enable row level security;
alter table members     enable row level security;

-- Count one hit; true while under the limit for the current window.
create or replace function rl_hit(p_key text, p_max int, p_window int) returns boolean
language plpgsql as $$
declare n int;
begin
  insert into rate_limits (key, count, reset_at) values (p_key, 1, now() + make_interval(secs => p_window))
  on conflict (key) do update set
    count    = case when rate_limits.reset_at < now() then 1 else rate_limits.count + 1 end,
    reset_at = case when rate_limits.reset_at < now() then now() + make_interval(secs => p_window) else rate_limits.reset_at end
  returning count into n;
  return n <= p_max;
end $$;

-- Check a code: 'ok' (and the code is used up), 'expired', 'locked', 'wrong' or 'wrong_last'.
create or replace function otp_check(p_key text, p_hash text, p_max int) returns text
language plpgsql as $$
declare r otp_codes;
begin
  select * into r from otp_codes where email_key = p_key for update;
  if not found or r.expires_at < now() then
    delete from otp_codes where email_key = p_key;
    return 'expired';
  end if;
  if r.tries >= p_max then
    delete from otp_codes where email_key = p_key;
    return 'locked';
  end if;
  if r.hash = p_hash then
    delete from otp_codes where email_key = p_key;
    return 'ok';
  end if;
  update otp_codes set tries = tries + 1 where email_key = p_key;
  return case when r.tries + 1 >= p_max then 'wrong_last' else 'wrong' end;
end $$;

-- Create an exchange with its encrypted matches in one transaction.
-- p_matches: [{ "k": email_key, "s": sealed }]
create or replace function create_event(p_id text, p_org_key text, p_data jsonb, p_expires timestamptz, p_matches jsonb)
returns void language plpgsql as $$
begin
  delete from events where expires_at < now();            -- tidy up old exchanges
  insert into events (id, org_key, data, expires_at) values (p_id, p_org_key, p_data, p_expires);
  insert into matches (event_id, email_key, sealed)
    select p_id, m->>'k', m->>'s' from jsonb_array_elements(p_matches) m;
  insert into members (email_key, event_id)
    select m->>'k', p_id from jsonb_array_elements(p_matches) m;
end $$;

-- Exchanges a person organises (with which people have opened, by email_key) and is part of.
create or replace function list_for(p_key text) returns jsonb
language sql stable as $$
  select jsonb_build_object(
    'organized', coalesce((
      select jsonb_agg(jsonb_build_object('id', e.id, 'data', e.data, 'created', e.created_at,
               'seen', coalesce((select jsonb_agg(m.email_key) from matches m where m.event_id = e.id and m.seen_at is not null), '[]'::jsonb))
             order by e.created_at desc)
      from events e where e.org_key = p_key and e.expires_at > now()), '[]'::jsonb),
    'joined', coalesce((
      select jsonb_agg(jsonb_build_object('id', e.id, 'data', e.data, 'created', e.created_at) order by e.created_at desc)
      from members mb join events e on e.id = mb.event_id
      where mb.email_key = p_key and e.expires_at > now()), '[]'::jsonb)
  )
$$;

-- Return one person's sealed match and mark it opened.
create or replace function reveal_match(p_event text, p_key text) returns text
language sql as $$
  update matches set seen_at = coalesce(seen_at, now())
  where event_id = p_event and email_key = p_key
  returning sealed
$$;

-- Only the server's secret key may call these.
revoke execute on function rl_hit(text, int, int), otp_check(text, text, int),
  create_event(text, text, jsonb, timestamptz, jsonb), list_for(text), reveal_match(text, text)
  from public, anon, authenticated;
grant execute on function rl_hit(text, int, int), otp_check(text, text, int),
  create_event(text, text, jsonb, timestamptz, jsonb), list_for(text), reveal_match(text, text)
  to service_role;

-- Belt and braces: the public roles get no table access at all.
revoke all on otp_codes, rate_limits, events, matches, members from anon, authenticated;

-- ---------- "Gift ready" chain (added 2026-12-17) ----------
-- A Santa marks their gift ready; the giftee gets an email with a private link (gift_token is
-- the HMAC of that link's secret, never the secret itself) and can thank their Santa through it.
alter table matches add column if not exists ready_at   timestamptz;
alter table matches add column if not exists gift_token text unique;
alter table matches add column if not exists thanked_at timestamptz;

-- Mark one Santa's gift ready. true only the first time, so the giftee is emailed once.
create or replace function mark_ready(p_event text, p_key text, p_token text) returns boolean
language sql as $$
  with u as (update matches set ready_at = now(), gift_token = p_token
             where event_id = p_event and email_key = p_key and ready_at is null returning 1)
  select exists (select 1 from u)
$$;

-- Undo mark_ready when the email could not be sent, so the Santa can try again.
create or replace function unmark_ready(p_event text, p_key text) returns void
language sql as $$
  update matches set ready_at = null, gift_token = null where event_id = p_event and email_key = p_key
$$;

-- When this person marked their own gift ready, and how many in the exchange have (a total only).
create or replace function match_status(p_event text, p_key text) returns jsonb
language sql stable as $$
  select jsonb_build_object(
    'ready_at', (select ready_at from matches where event_id = p_event and email_key = p_key),
    'ready',    (select count(*) from matches where event_id = p_event and ready_at is not null),
    'total',    (select count(*) from matches where event_id = p_event))
$$;

-- The Santa's match a gift link points to, while the exchange is live.
create or replace function gift_by_token(p_token text) returns jsonb
language sql stable as $$
  select jsonb_build_object('event_id', m.event_id, 'sealed', m.sealed, 'thanked_at', m.thanked_at)
  from matches m join events e on e.id = m.event_id
  where m.gift_token = p_token and e.expires_at > now()
$$;

-- Record the giftee's thank-you once; set p_on false to undo when the email fails.
create or replace function set_thanked(p_token text, p_on boolean) returns boolean
language sql as $$
  with u as (update matches set thanked_at = case when p_on then now() end
             where gift_token = p_token and (thanked_at is null) = p_on returning 1)
  select exists (select 1 from u)
$$;

revoke execute on function mark_ready(text, text, text), unmark_ready(text, text), match_status(text, text),
  gift_by_token(text), set_thanked(text, boolean) from public, anon, authenticated;
grant execute on function mark_ready(text, text, text), unmark_ready(text, text), match_status(text, text),
  gift_by_token(text), set_thanked(text, boolean) to service_role;
