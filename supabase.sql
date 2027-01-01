-- Escape the Darkness: accounts, progress and leaderboard for Supabase.
-- Run once: Supabase dashboard > SQL Editor > paste all of this > Run. Running it again is safe and deletes nothing.
--
-- The tables sit in their own schema, "game", which the internet cannot reach. The game may only call the seven
-- game_... functions at the end, and each of them checks what it is given. That is why they are "security definer".

create extension if not exists pgcrypto with schema extensions;
create schema if not exists game;
revoke all on schema game from public, anon, authenticated;

create table if not exists game.players (
  id bigint generated always as identity primary key,
  name text not null check (name ~ '^[A-Za-z0-9_-]{3,20}$'),
  password_hash text not null,                          -- bcrypt, never the password itself
  created_at timestamptz not null default now(),
  last_login timestamptz not null default now()
);
alter table game.players add column if not exists closet jsonb;      -- shop: what is owned and worn, by place in the game's lists
create unique index if not exists players_name on game.players (lower(name));

create table if not exists game.results (               -- one row per player and level: most stars, fastest time
  player_id bigint not null references game.players on delete cascade,
  level int not null,
  stars int check (stars between 1 and 3),
  seconds double precision check (seconds > 0),
  primary key (player_id, level)
);
-- the number of levels in the game; also in game.store and game_leaderboard below
alter table game.results drop constraint if exists results_level_check;
alter table game.results add constraint results_level_check check (level between 1 and 250);
create index if not exists results_by_level on game.results (level, seconds);

create table if not exists game.sessions (              -- who is logged in; only a hash of the browser's token
  token_hash text primary key,
  player_id bigint not null references game.players on delete cascade,
  expires timestamptz not null
);
create table if not exists game.login_tries (           -- slows down password guessing
  name text primary key,
  tries int not null,
  until timestamptz not null
);
create table if not exists game.daily (                 -- the daily challenge: each player's fastest escape per day, days counted from 1970
  player_id bigint not null references game.players on delete cascade,
  day int not null,
  seconds double precision not null check (seconds between 3 and 36000),
  primary key (player_id, day)
);
create index if not exists daily_by_day on game.daily (day, seconds);
alter table game.daily enable row level security;
alter table game.players enable row level security;     -- no policies: closed even if someone exposes the schema
alter table game.results enable row level security;
alter table game.sessions enable row level security;
alter table game.login_tries enable row level security;

-- ── helpers, not callable from outside ──
create or replace function game.hash(t text) returns text language sql immutable set search_path = '' as
$$ select encode(sha256(convert_to(t, 'UTF8')), 'hex') $$;

create or replace function game.who(p_token text) returns bigint language sql stable set search_path = '' as
$$ select player_id from game.sessions where token_hash = game.hash(p_token) and expires > now() $$;

create or replace function game.store(p_id bigint, p jsonb) returns void language sql set search_path = '' as $$
  -- keeps the best of both. Anything malformed is dropped.
  insert into game.results as r (player_id, level, stars, seconds)
  select p_id, n, s, t from (
    select n,
      case when jsonb_typeof(p->'stars'->n::text) = 'number' then
        case when (p->'stars'->>n::text)::numeric in (1, 2, 3) then (p->'stars'->>n::text)::numeric::int end end as s,
      case when jsonb_typeof(p->'best'->n::text) = 'number' then
        case when (p->'best'->>n::text)::numeric between 0.01 and 999999 then (p->'best'->>n::text)::double precision end end as t
    from generate_series(1, 250) as n) as v
  where s is not null or t is not null
  on conflict (player_id, level) do update set
    stars = greatest(r.stars, excluded.stars), seconds = least(r.seconds, excluded.seconds);
  -- the shop: whatever was ever bought stays, and what was put on last is worn. Only known shelves and numbers get in.
  update game.players as g set closet = jsonb_build_object(
    'own', (select jsonb_object_agg(k, (select coalesce(jsonb_agg(n), '[]') from generate_series(0, 199) as n
      where g.closet->'own'->k @> to_jsonb(n) or p->'closet'->'own'->k @> to_jsonb(n))) from unnest(array['hero', 'guard', 'drone', 'radio', 'grenade', 'floor', 'emote']) as k),
    'on', coalesce(g.closet->'on', '{}') || coalesce((select jsonb_object_agg(k, n) from unnest(array['hero', 'guard', 'drone', 'radio', 'grenade', 'floor', 'emote']) as k, generate_series(0, 199) as n
      where p->'closet'->'on'->k = to_jsonb(n)), '{}'))
  where g.id = p_id and jsonb_typeof(p->'closet') = 'object'
$$;

create or replace function game.account(p_id bigint) returns jsonb language sql stable set search_path = '' as $$
  select jsonb_build_object('user', p.name, 'progress', jsonb_build_object('closet', p.closet,
    'stars', coalesce((select jsonb_object_agg(level, stars) from game.results where player_id = p_id and stars is not null), '{}'),
    'best', coalesce((select jsonb_object_agg(level, seconds) from game.results where player_id = p_id and seconds is not null), '{}')))
  from game.players p where p.id = p_id
$$;

create or replace function game.log_in(p_id bigint) returns jsonb language plpgsql set search_path = '' as $$
declare v_token text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  delete from game.sessions where expires <= now();
  insert into game.sessions values (game.hash(v_token), p_id, now() + interval '30 days');
  return game.account(p_id) || jsonb_build_object('token', v_token);
end $$;

create or replace function game.refuse(p_status int, p_text text) returns jsonb language sql immutable set search_path = '' as
$$ select jsonb_build_object('status', p_status, 'error', p_text) $$;

revoke execute on all functions in schema game from public, anon, authenticated;

-- ── what the game may call ──
create or replace function public.game_signup(p_name text, p_password text, p_progress jsonb default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v_id bigint;
begin
  if p_name is null or p_name !~ '^[A-Za-z0-9_-]{3,20}$' then return game.refuse(400, 'Use 3 to 20 letters, numbers, - or _ for the username.'); end if;
  if p_password is null or length(p_password) < 8 then return game.refuse(400, 'Use a password of at least 8 characters.'); end if;
  if length(p_progress::text) > 20000 then return game.refuse(413, 'Too much data.'); end if;
  if exists (select from game.players where lower(name) = lower(p_name)) then return game.refuse(409, 'That username is taken.'); end if;
  insert into game.players (name, password_hash) values (p_name, extensions.crypt(game.hash(p_password), extensions.gen_salt('bf', 10)))
    on conflict do nothing returning id into v_id;
  if v_id is null then return game.refuse(409, 'That username is taken.'); end if;
  perform game.store(v_id, p_progress);
  return game.log_in(v_id);
end $$;

create or replace function public.game_login(p_name text, p_password text, p_progress jsonb default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v_player game.players; v_tries int; v_hash text;
begin
  if p_name is null or p_password is null or length(p_name) > 20 then return game.refuse(401, 'Wrong username or password.'); end if;
  if length(p_progress::text) > 20000 then return game.refuse(413, 'Too much data.'); end if;
  delete from game.login_tries where until <= now();
  insert into game.login_tries as t values (lower(p_name), 1, now() + interval '15 minutes')      -- counted first, so parallel guesses are limited too
    on conflict (name) do update set tries = t.tries + 1 returning tries into v_tries;
  if v_tries > 10 then return game.refuse(429, 'Too many wrong passwords. Try again in 15 minutes.'); end if;
  select * into v_player from game.players where lower(name) = lower(p_name);
  v_hash := coalesce(v_player.password_hash, '$2a$10$abcdefghijklmnopqrstuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu');     -- unknown names take just as long
  if extensions.crypt(game.hash(p_password), v_hash) <> v_hash or v_player.id is null then return game.refuse(401, 'Wrong username or password.'); end if;
  delete from game.login_tries where name = lower(p_name);
  update game.players set last_login = now() where id = v_player.id;
  perform game.store(v_player.id, p_progress);
  return game.log_in(v_player.id);
end $$;

create or replace function public.game_logout(p_token text) returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  delete from game.sessions where token_hash = game.hash(p_token);
  return jsonb_build_object('user', null);
end $$;

create or replace function public.game_me(p_token text) returns jsonb language sql stable security definer set search_path = '' as
$$ select coalesce(game.account(game.who(p_token)), jsonb_build_object('user', null)) $$;

create or replace function public.game_progress(p_token text, p_progress jsonb) returns jsonb language plpgsql security definer set search_path = '' as $$
declare v_id bigint := game.who(p_token);
begin
  if v_id is null then return game.refuse(401, 'You are logged out.'); end if;
  if length(p_progress::text) > 20000 then return game.refuse(413, 'Too much data.'); end if;
  perform game.store(v_id, p_progress);
  return game.account(v_id);
end $$;

-- Level 0 is the overall list: most stars, then most levels, then least total time. One level: fastest time.
-- Only names and results come out: the first 20, and the asking player's own place.
create or replace function public.game_leaderboard(p_level int default 0, p_token text default null)
returns jsonb language plpgsql stable security definer set search_path = '' as $$
declare v_me bigint := game.who(p_token); v_out jsonb;
begin
  if p_level is null or p_level not between 0 and 250 then return game.refuse(400, 'There is no such level.'); end if;
  with list as (
    select p.id, p.name, sum(r.stars) as stars, count(*) as levels, coalesce(sum(r.seconds), 0) as time
    from game.results r join game.players p on p.id = r.player_id
    where r.stars is not null and (p_level = 0 or r.level = p_level and r.seconds is not null) group by p.id
  ), ranked as (
    select *, count(*) over () as total, row_number() over (order by case when p_level = 0 then stars end desc nulls last,
      case when p_level = 0 then levels end desc nulls last, time, lower(name)) as rank from list
  ), rows as (
    select rank, total, id, jsonb_build_object('rank', rank, 'name', name, 'stars', stars, 'time', time)
      || case when p_level = 0 then jsonb_build_object('levels', levels) else '{}' end
      || case when id = v_me then '{"you": true}'::jsonb else '{}' end as line
    from ranked where rank <= 20 or id = v_me
  )
  select jsonb_build_object('total', coalesce(max(total), 0), 'rows', coalesce(jsonb_agg(line order by rank) filter (where rank <= 20), '[]'),
    'you', (select line from rows where id = v_me)) into v_out from rows;
  return v_out;
end $$;

-- The daily challenge: with a time it is saved first, for today or yesterday only. Gives back that day's list.
create or replace function public.game_daily(p_token text default null, p_day int default null, p_seconds double precision default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v_me bigint := game.who(p_token); v_today int := floor(extract(epoch from now()) / 86400); v_out jsonb;
begin
  if p_day is null or p_day not between 20000 and v_today + 1 then return game.refuse(400, 'There is no such day.'); end if;
  if p_seconds is not null then
    if v_me is null then return game.refuse(401, 'You are logged out.'); end if;
    if p_day < v_today - 1 or not p_seconds between 3 and 36000 then return game.refuse(400, 'This time cannot be saved.'); end if;
    insert into game.daily as d values (v_me, p_day, p_seconds) on conflict (player_id, day) do update set seconds = least(d.seconds, excluded.seconds);
  end if;
  with ranked as (
    select p.id, p.name, d.seconds, count(*) over () as total, row_number() over (order by d.seconds, lower(p.name)) as rank
    from game.daily d join game.players p on p.id = d.player_id where d.day = p_day
  ), rows as (
    select rank, total, id, jsonb_build_object('rank', rank, 'name', name, 'time', seconds) || case when id = v_me then '{"you": true}'::jsonb else '{}' end as line from ranked where rank <= 20 or id = v_me
  )
  select jsonb_build_object('total', coalesce(max(total), 0), 'rows', coalesce(jsonb_agg(line order by rank) filter (where rank <= 20), '[]'), 'you', (select line from rows where id = v_me)) into v_out from rows;
  return v_out;
end $$;

revoke execute on function public.game_daily from public;
grant execute on function public.game_daily to anon, authenticated;
revoke execute on function public.game_signup, public.game_login, public.game_logout, public.game_me, public.game_progress, public.game_leaderboard from public;
grant execute on function public.game_signup, public.game_login, public.game_logout, public.game_me, public.game_progress, public.game_leaderboard to anon, authenticated;
notify pgrst, 'reload schema';                          -- lets the game see the functions right away
