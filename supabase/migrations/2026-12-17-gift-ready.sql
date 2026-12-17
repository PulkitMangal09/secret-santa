-- Run once in Supabase: SQL Editor -> New query -> paste -> Run. Safe to run twice.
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
