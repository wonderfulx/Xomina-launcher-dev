-- Xomina-native accounts and opaque, rotating sessions.
create schema if not exists private;
create extension if not exists pgcrypto with schema extensions;

revoke all on schema private from public, anon, authenticated;
grant usage on schema private to service_role;

create table if not exists private.xomina_accounts (
  id uuid primary key default gen_random_uuid(),
  username text not null check (username ~ '^[a-z0-9_]{3,24}$'),
  password_hash text not null,
  recovery_hash bytea not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  disabled_at timestamptz
);
create unique index if not exists xomina_accounts_username_lower_uq
  on private.xomina_accounts (lower(username));

create table if not exists private.xomina_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references private.xomina_accounts(id) on delete cascade,
  access_hash bytea not null unique,
  refresh_hash bytea not null unique,
  client_label text not null default 'Xomina Launcher' check (length(client_label) between 1 and 80),
  access_expires_at timestamptz not null,
  refresh_expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  last_used_at timestamptz not null default now(),
  revoked_at timestamptz,
  check (refresh_expires_at > access_expires_at)
);
create index if not exists xomina_sessions_user_active_idx
  on private.xomina_sessions (user_id, refresh_expires_at desc)
  where revoked_at is null;

create table if not exists private.xomina_login_attempts (
  key_hash bytea primary key,
  attempts integer not null default 0 check (attempts >= 0),
  window_started_at timestamptz not null default now(),
  blocked_until timestamptz
);
create index if not exists xomina_login_attempts_window_idx
  on private.xomina_login_attempts (window_started_at);

alter table private.xomina_accounts enable row level security;
alter table private.xomina_accounts force row level security;
alter table private.xomina_sessions enable row level security;
alter table private.xomina_sessions force row level security;
alter table private.xomina_login_attempts enable row level security;
alter table private.xomina_login_attempts force row level security;

revoke all on all tables in schema private from public, anon, authenticated;
grant select, insert, update, delete on private.xomina_accounts to service_role;
grant select, insert, update, delete on private.xomina_sessions to service_role;
grant select, insert, update, delete on private.xomina_login_attempts to service_role;

create or replace function private.issue_xomina_session(p_user_id uuid, p_client_label text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_access text := encode(extensions.gen_random_bytes(32), 'hex');
  v_refresh text := encode(extensions.gen_random_bytes(32), 'hex');
  v_session_id uuid;
  v_user private.xomina_accounts%rowtype;
begin
  select * into v_user
  from private.xomina_accounts
  where id = p_user_id and disabled_at is null;

  if not found then
    raise exception using errcode = '28000', message = 'invalid_credentials';
  end if;

  insert into private.xomina_sessions (
    user_id, access_hash, refresh_hash, client_label,
    access_expires_at, refresh_expires_at
  ) values (
    p_user_id,
    extensions.digest(convert_to(v_access, 'UTF8'), 'sha256'),
    extensions.digest(convert_to(v_refresh, 'UTF8'), 'sha256'),
    coalesce(nullif(left(trim(p_client_label), 80), ''), 'Xomina Launcher'),
    now() + interval '15 minutes',
    now() + interval '30 days'
  ) returning id into v_session_id;

  return jsonb_build_object(
    'user', jsonb_build_object('id', v_user.id, 'username', v_user.username),
    'session_id', v_session_id,
    'access_token', v_access,
    'refresh_token', v_refresh,
    'access_expires_in', 900,
    'refresh_expires_in', 2592000
  );
end;
$$;

create or replace function public.xomina_register(
  p_username text,
  p_password text,
  p_client_label text default 'Xomina Launcher'
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_username text := lower(trim(p_username));
  v_recovery text := encode(extensions.gen_random_bytes(24), 'hex');
  v_user_id uuid;
  v_session jsonb;
begin
  if v_username is null
     or v_username !~ '^[a-z0-9_]{3,24}
    raise exception using errcode = '22023', message = 'invalid_registration';
  end if;

  insert into private.xomina_accounts (username, password_hash, recovery_hash)
  values (
    v_username,
    extensions.crypt(p_password, extensions.gen_salt('bf', 12)),
    extensions.digest(convert_to(v_recovery, 'UTF8'), 'sha256')
  )
  returning id into v_user_id;

  v_session := private.issue_xomina_session(v_user_id, p_client_label);
  return v_session || jsonb_build_object('recovery_code', v_recovery);
exception
  when unique_violation then
    raise exception using errcode = '23505', message = 'username_taken';
end;
$$;

create or replace function public.xomina_login(
  p_username text,
  p_password text,
  p_rate_key text default 'unknown',
  p_client_label text default 'Xomina Launcher'
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_username text := lower(trim(p_username));
  v_key bytea := extensions.digest(convert_to(lower(trim(p_username)) || ':' || coalesce(p_rate_key, 'unknown'), 'UTF8'), 'sha256');
  v_attempts private.xomina_login_attempts%rowtype;
  v_user_id uuid;
  v_password_hash text;
  v_dummy text;
begin
  select * into v_attempts
  from private.xomina_login_attempts
  where key_hash = v_key
  for update;

  if found and v_attempts.blocked_until > now() then
    raise exception using errcode = 'P0001', message = 'rate_limited';
  end if;

  select id, password_hash into v_user_id, v_password_hash
  from private.xomina_accounts
  where username = v_username and disabled_at is null;

  if not found then
    v_dummy := extensions.crypt(p_password, extensions.gen_salt('bf', 12));
  elsif extensions.crypt(p_password, v_password_hash) <> v_password_hash then
    v_user_id := null;
  end if;

  if v_user_id is null then
    insert into private.xomina_login_attempts (key_hash, attempts, window_started_at, blocked_until)
    values (v_key, 1, now(), null)
    on conflict (key_hash) do update set
      attempts = case
        when private.xomina_login_attempts.window_started_at < now() - interval '15 minutes' then 1
        else private.xomina_login_attempts.attempts + 1
      end,
      window_started_at = case
        when private.xomina_login_attempts.window_started_at < now() - interval '15 minutes' then now()
        else private.xomina_login_attempts.window_started_at
      end,
      blocked_until = case
        when (case
          when private.xomina_login_attempts.window_started_at < now() - interval '15 minutes' then 1
          else private.xomina_login_attempts.attempts + 1
        end) >= 10 then now() + interval '15 minutes'
        else null
      end;
    raise exception using errcode = '28000', message = 'invalid_credentials';
  end if;

  delete from private.xomina_login_attempts where key_hash = v_key;
  return private.issue_xomina_session(v_user_id, p_client_label);
end;
$$;

create or replace function public.xomina_refresh(p_refresh_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_session private.xomina_sessions%rowtype;
  v_access text := encode(extensions.gen_random_bytes(32), 'hex');
  v_refresh text := encode(extensions.gen_random_bytes(32), 'hex');
  v_user private.xomina_accounts%rowtype;
begin
  if p_refresh_token !~ '^[0-9a-f]{64}$' then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  select * into v_session
  from private.xomina_sessions
  where refresh_hash = extensions.digest(convert_to(p_refresh_token, 'UTF8'), 'sha256')
    and revoked_at is null
    and refresh_expires_at > now()
  for update;

  if not found then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  select * into v_user from private.xomina_accounts
  where id = v_session.user_id and disabled_at is null;

  if not found then
    update private.xomina_sessions set revoked_at = now() where id = v_session.id;
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  update private.xomina_sessions
  set access_hash = extensions.digest(convert_to(v_access, 'UTF8'), 'sha256'),
      refresh_hash = extensions.digest(convert_to(v_refresh, 'UTF8'), 'sha256'),
      access_expires_at = now() + interval '15 minutes',
      refresh_expires_at = now() + interval '30 days',
      last_used_at = now()
  where id = v_session.id;

  return jsonb_build_object(
    'user', jsonb_build_object('id', v_user.id, 'username', v_user.username),
    'session_id', v_session.id,
    'access_token', v_access,
    'refresh_token', v_refresh,
    'access_expires_in', 900,
    'refresh_expires_in', 2592000
  );
end;
$$;

create or replace function public.xomina_authenticate_access(p_access_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user private.xomina_accounts%rowtype;
  v_session_id uuid;
begin
  if p_access_token !~ '^[0-9a-f]{64}$' then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  update private.xomina_sessions s
  set last_used_at = now()
  from private.xomina_accounts a
  where s.access_hash = extensions.digest(convert_to(p_access_token, 'UTF8'), 'sha256')
    and s.user_id = a.id
    and s.revoked_at is null
    and s.access_expires_at > now()
    and a.disabled_at is null
  returning s.user_id, s.id into v_user.id, v_session_id;

  if v_session_id is null then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  select * into v_user from private.xomina_accounts where id = v_user.id;
  return jsonb_build_object('user', jsonb_build_object('id', v_user.id, 'username', v_user.username), 'session_id', v_session_id);
end;
$$;

create or replace function public.xomina_logout(p_refresh_token text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if p_refresh_token ~ '^[0-9a-f]{64}$' then
    update private.xomina_sessions
    set revoked_at = coalesce(revoked_at, now())
    where refresh_hash = extensions.digest(convert_to(p_refresh_token, 'UTF8'), 'sha256');
  end if;
  return true;
end;
$$;

create or replace function public.xomina_recover(
  p_username text,
  p_recovery_code text,
  p_new_password text,
  p_client_label text default 'Xomina Launcher'
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user private.xomina_accounts%rowtype;
  v_recovery text := encode(extensions.gen_random_bytes(24), 'hex');
  v_session jsonb;
begin
  if octet_length(p_new_password) < 12 or octet_length(p_new_password) > 72 then
    raise exception using errcode = '22023', message = 'invalid_password';
  end if;

  select * into v_user
  from private.xomina_accounts
  where username = lower(trim(p_username))
    and recovery_hash = extensions.digest(convert_to(p_recovery_code, 'UTF8'), 'sha256')
    and disabled_at is null
  for update;

  if not found then
    raise exception using errcode = '28000', message = 'invalid_recovery';
  end if;

  update private.xomina_accounts
  set password_hash = extensions.crypt(p_new_password, extensions.gen_salt('bf', 12)),
      recovery_hash = extensions.digest(convert_to(v_recovery, 'UTF8'), 'sha256'),
      updated_at = now()
  where id = v_user.id;

  update private.xomina_sessions set revoked_at = now()
  where user_id = v_user.id and revoked_at is null;

  v_session := private.issue_xomina_session(v_user.id, p_client_label);
  return v_session || jsonb_build_object('recovery_code', v_recovery);
end;
$$;

revoke all on function private.issue_xomina_session(uuid, text) from public, anon, authenticated;
revoke all on function public.xomina_register(text, text, text) from public, anon, authenticated;
revoke all on function public.xomina_login(text, text, text, text) from public, anon, authenticated;
revoke all on function public.xomina_refresh(text) from public, anon, authenticated;
revoke all on function public.xomina_authenticate_access(text) from public, anon, authenticated;
revoke all on function public.xomina_logout(text) from public, anon, authenticated;
revoke all on function public.xomina_recover(text, text, text, text) from public, anon, authenticated;
grant execute on function public.xomina_register(text, text, text) to service_role;
grant execute on function public.xomina_login(text, text, text, text) to service_role;
grant execute on function public.xomina_refresh(text) to service_role;
grant execute on function public.xomina_authenticate_access(text) to service_role;
grant execute on function public.xomina_logout(text) to service_role;
grant execute on function public.xomina_recover(text, text, text, text) to service_role;

     or p_password is null
     or octet_length(p_password) < 12
     or octet_length(p_password) > 72 then
    raise exception using errcode = '22023', message = 'invalid_registration';
  end if;

  insert into private.xomina_accounts (username, password_hash, recovery_hash)
  values (
    v_username,
    extensions.crypt(p_password, extensions.gen_salt('bf', 12)),
    extensions.digest(convert_to(v_recovery, 'UTF8'), 'sha256')
  )
  returning id into v_user_id;

  v_session := private.issue_xomina_session(v_user_id, p_client_label);
  return v_session || jsonb_build_object('recovery_code', v_recovery);
exception
  when unique_violation then
    raise exception using errcode = '23505', message = 'username_taken';
end;
$$;

create or replace function public.xomina_login(
  p_username text,
  p_password text,
  p_rate_key text default 'unknown',
  p_client_label text default 'Xomina Launcher'
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_username text := lower(trim(p_username));
  v_key bytea := extensions.digest(convert_to(lower(trim(p_username)) || ':' || coalesce(p_rate_key, 'unknown'), 'UTF8'), 'sha256');
  v_attempts private.xomina_login_attempts%rowtype;
  v_user private.xomina_accounts%rowtype;
  v_dummy text;
begin
  select * into v_attempts
  from private.xomina_login_attempts
  where key_hash = v_key
  for update;

  if found and v_attempts.blocked_until > now() then
    raise exception using errcode = 'P0001', message = 'rate_limited';
  end if;

  select * into v_user
  from private.xomina_accounts
  where username = v_username and disabled_at is null;

  if not found then
    v_dummy := extensions.crypt(p_password, extensions.gen_salt('bf', 12));
  elsif extensions.crypt(p_password, v_user.password_hash) <> v_user.password_hash then
    v_user.id := null;
  end if;

  if v_user.id is null then
    insert into private.xomina_login_attempts (key_hash, attempts, window_started_at, blocked_until)
    values (v_key, 1, now(), null)
    on conflict (key_hash) do update set
      attempts = case
        when private.xomina_login_attempts.window_started_at < now() - interval '15 minutes' then 1
        else private.xomina_login_attempts.attempts + 1
      end,
      window_started_at = case
        when private.xomina_login_attempts.window_started_at < now() - interval '15 minutes' then now()
        else private.xomina_login_attempts.window_started_at
      end,
      blocked_until = case
        when (case
          when private.xomina_login_attempts.window_started_at < now() - interval '15 minutes' then 1
          else private.xomina_login_attempts.attempts + 1
        end) >= 10 then now() + interval '15 minutes'
        else null
      end;
    raise exception using errcode = '28000', message = 'invalid_credentials';
  end if;

  delete from private.xomina_login_attempts where key_hash = v_key;
  return private.issue_xomina_session(v_user.id, p_client_label);
end;
$$;

create or replace function public.xomina_refresh(p_refresh_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_session private.xomina_sessions%rowtype;
  v_access text := encode(extensions.gen_random_bytes(32), 'hex');
  v_refresh text := encode(extensions.gen_random_bytes(32), 'hex');
  v_user private.xomina_accounts%rowtype;
begin
  if p_refresh_token !~ '^[0-9a-f]{64}$' then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  select * into v_session
  from private.xomina_sessions
  where refresh_hash = extensions.digest(convert_to(p_refresh_token, 'UTF8'), 'sha256')
    and revoked_at is null
    and refresh_expires_at > now()
  for update;

  if not found then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  select * into v_user from private.xomina_accounts
  where id = v_session.user_id and disabled_at is null;

  if not found then
    update private.xomina_sessions set revoked_at = now() where id = v_session.id;
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  update private.xomina_sessions
  set access_hash = extensions.digest(convert_to(v_access, 'UTF8'), 'sha256'),
      refresh_hash = extensions.digest(convert_to(v_refresh, 'UTF8'), 'sha256'),
      access_expires_at = now() + interval '15 minutes',
      refresh_expires_at = now() + interval '30 days',
      last_used_at = now()
  where id = v_session.id;

  return jsonb_build_object(
    'user', jsonb_build_object('id', v_user.id, 'username', v_user.username),
    'session_id', v_session.id,
    'access_token', v_access,
    'refresh_token', v_refresh,
    'access_expires_in', 900,
    'refresh_expires_in', 2592000
  );
end;
$$;

create or replace function public.xomina_authenticate_access(p_access_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user private.xomina_accounts%rowtype;
  v_session_id uuid;
begin
  if p_access_token !~ '^[0-9a-f]{64}$' then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  update private.xomina_sessions s
  set last_used_at = now()
  from private.xomina_accounts a
  where s.access_hash = extensions.digest(convert_to(p_access_token, 'UTF8'), 'sha256')
    and s.user_id = a.id
    and s.revoked_at is null
    and s.access_expires_at > now()
    and a.disabled_at is null
  returning s.user_id, s.id into v_user.id, v_session_id;

  if v_session_id is null then
    raise exception using errcode = '28000', message = 'invalid_session';
  end if;

  select * into v_user from private.xomina_accounts where id = v_user.id;
  return jsonb_build_object('user', jsonb_build_object('id', v_user.id, 'username', v_user.username), 'session_id', v_session_id);
end;
$$;

create or replace function public.xomina_logout(p_refresh_token text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if p_refresh_token ~ '^[0-9a-f]{64}$' then
    update private.xomina_sessions
    set revoked_at = coalesce(revoked_at, now())
    where refresh_hash = extensions.digest(convert_to(p_refresh_token, 'UTF8'), 'sha256');
  end if;
  return true;
end;
$$;

create or replace function public.xomina_recover(
  p_username text,
  p_recovery_code text,
  p_new_password text,
  p_client_label text default 'Xomina Launcher'
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user private.xomina_accounts%rowtype;
  v_recovery text := encode(extensions.gen_random_bytes(24), 'hex');
  v_session jsonb;
begin
  if octet_length(p_new_password) < 12 or octet_length(p_new_password) > 72 then
    raise exception using errcode = '22023', message = 'invalid_password';
  end if;

  select * into v_user
  from private.xomina_accounts
  where username = lower(trim(p_username))
    and recovery_hash = extensions.digest(convert_to(p_recovery_code, 'UTF8'), 'sha256')
    and disabled_at is null
  for update;

  if not found then
    raise exception using errcode = '28000', message = 'invalid_recovery';
  end if;

  update private.xomina_accounts
  set password_hash = extensions.crypt(p_new_password, extensions.gen_salt('bf', 12)),
      recovery_hash = extensions.digest(convert_to(v_recovery, 'UTF8'), 'sha256'),
      updated_at = now()
  where id = v_user.id;

  update private.xomina_sessions set revoked_at = now()
  where user_id = v_user.id and revoked_at is null;

  v_session := private.issue_xomina_session(v_user.id, p_client_label);
  return v_session || jsonb_build_object('recovery_code', v_recovery);
end;
$$;

revoke all on function private.issue_xomina_session(uuid, text) from public, anon, authenticated;
revoke all on function public.xomina_register(text, text, text) from public, anon, authenticated;
revoke all on function public.xomina_login(text, text, text, text) from public, anon, authenticated;
revoke all on function public.xomina_refresh(text) from public, anon, authenticated;
revoke all on function public.xomina_authenticate_access(text) from public, anon, authenticated;
revoke all on function public.xomina_logout(text) from public, anon, authenticated;
revoke all on function public.xomina_recover(text, text, text, text) from public, anon, authenticated;
grant execute on function public.xomina_register(text, text, text) to service_role;
grant execute on function public.xomina_login(text, text, text, text) to service_role;
grant execute on function public.xomina_refresh(text) to service_role;
grant execute on function public.xomina_authenticate_access(text) to service_role;
grant execute on function public.xomina_logout(text) to service_role;
grant execute on function public.xomina_recover(text, text, text, text) to service_role;
