-- Bound public account creation per network source to reduce automated signup abuse.
create table if not exists private.xomina_registration_limits (
  key_hash bytea primary key,
  attempts integer not null default 0 check (attempts >= 0),
  window_started_at timestamptz not null default now(),
  blocked_until timestamptz
);

alter table private.xomina_registration_limits enable row level security;
alter table private.xomina_registration_limits force row level security;
revoke all on private.xomina_registration_limits from public, anon, authenticated;
grant select, insert, update, delete on private.xomina_registration_limits to service_role;

drop function public.xomina_register(text, text, text);

create or replace function public.xomina_register(
  p_username text,
  p_password text,
  p_client_label text default 'Xomina Launcher',
  p_rate_key text default 'unknown'
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_username text := lower(trim(coalesce(p_username, '')));
  v_recovery text := encode(extensions.gen_random_bytes(24), 'hex');
  v_user_id uuid;
  v_session jsonb;
  v_key bytea;
  v_blocked_until timestamptz;
begin
  if p_username is null
     or v_username !~ '^[a-z0-9_]{3,24}$'
     or p_password is null
     or octet_length(p_password) < 12
     or octet_length(p_password) > 72 then
    raise exception using errcode = '22023', message = 'invalid_registration';
  end if;

  v_key := extensions.digest(convert_to(coalesce(p_rate_key, 'unknown'), 'UTF8'), 'sha256');
  insert into private.xomina_registration_limits (key_hash, attempts, window_started_at, blocked_until)
  values (v_key, 1, now(), null)
  on conflict (key_hash) do update set
    attempts = case
      when private.xomina_registration_limits.window_started_at < now() - interval '1 hour' then 1
      else private.xomina_registration_limits.attempts + 1
    end,
    window_started_at = case
      when private.xomina_registration_limits.window_started_at < now() - interval '1 hour' then now()
      else private.xomina_registration_limits.window_started_at
    end,
    blocked_until = case
      when (case
        when private.xomina_registration_limits.window_started_at < now() - interval '1 hour' then 1
        else private.xomina_registration_limits.attempts + 1
      end) >= 5 then now() + interval '1 hour'
      else null
    end
  returning blocked_until into v_blocked_until;

  if v_blocked_until > now() then
    return jsonb_build_object('error', 'rate_limited');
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

revoke all on function public.xomina_register(text, text, text, text) from public, anon, authenticated;
grant execute on function public.xomina_register(text, text, text, text) to service_role;
