create or replace function public.apply_moderation_action(
  p_actor_id uuid,
  p_report_id uuid,
  p_action text,
  p_reason text,
  p_expires_at timestamptz default null
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_report private.moderation_reports%rowtype;
  v_action_id uuid;
  v_is_owner boolean;
  v_is_admin boolean;
  v_is_moderator boolean;
  v_reason text;
begin
  if p_actor_id is null or p_report_id is null then
    raise exception using errcode = '22023', message = 'invalid request';
  end if;

  select
    coalesce(bool_or(role = 'owner'), false),
    coalesce(bool_or(role = 'admin'), false),
    coalesce(bool_or(role = 'moderator'), false)
  into v_is_owner, v_is_admin, v_is_moderator
  from private.user_roles
  where issuer = 'supabase'
    and subject = p_actor_id::text
    and revoked_at is null;

  if not (v_is_owner or v_is_admin or v_is_moderator) then
    raise exception using errcode = '42501', message = 'moderation role required';
  end if;

  if p_action not in (
    'warn', 'mute', 'temporary_ban', 'permanent_ban',
    'content_restriction', 'account_restriction', 'revoke'
  ) then
    raise exception using errcode = '22023', message = 'invalid moderation action';
  end if;

  if p_action in ('permanent_ban', 'account_restriction', 'revoke')
     and not (v_is_owner or v_is_admin) then
    raise exception using errcode = '42501', message = 'administrator role required';
  end if;

  if p_action = 'temporary_ban'
     and (p_expires_at is null or p_expires_at <= pg_catalog.now()) then
    raise exception using errcode = '22023', message = 'temporary ban requires a future expiry';
  end if;

  if p_expires_at is not null and p_expires_at <= pg_catalog.now() then
    raise exception using errcode = '22023', message = 'expiry must be in the future';
  end if;

  v_reason := pg_catalog.btrim(coalesce(p_reason, ''));
  if pg_catalog.length(v_reason) < 1 or pg_catalog.length(v_reason) > 1000 then
    raise exception using errcode = '22023', message = 'invalid moderation reason';
  end if;

  select * into v_report
  from private.moderation_reports
  where id = p_report_id
  for update;

  if not found then
    raise exception using errcode = 'P0002', message = 'report not found';
  end if;

  if v_report.status not in ('open', 'triaged') then
    raise exception using errcode = '55000', message = 'report is already closed';
  end if;

  if v_report.target_issuer = 'supabase'
     and v_report.target_subject = p_actor_id::text
     and not v_is_owner then
    raise exception using errcode = '42501', message = 'cannot moderate own account';
  end if;

  insert into private.moderation_actions (
    report_id, actor_issuer, actor_subject,
    target_issuer, target_subject, action, reason, expires_at
  ) values (
    p_report_id, 'supabase', p_actor_id::text,
    v_report.target_issuer, v_report.target_subject,
    p_action, v_reason, p_expires_at
  )
  returning id into v_action_id;

  update private.moderation_reports
     set status = 'actioned', updated_at = pg_catalog.now()
   where id = p_report_id;

  insert into private.audit_events (
    actor_issuer, actor_subject, event_type,
    target_issuer, target_subject, metadata
  ) values (
    'supabase', p_actor_id::text, 'moderation.' || p_action,
    v_report.target_issuer, v_report.target_subject,
    pg_catalog.jsonb_build_object(
      'report_id', p_report_id,
      'action_id', v_action_id,
      'reason', v_reason,
      'expires_at', p_expires_at
    )
  );

  return v_action_id;
end;
$function$;

revoke all on function public.apply_moderation_action(uuid, uuid, text, text, timestamptz) from public, anon, authenticated;
grant execute on function public.apply_moderation_action(uuid, uuid, text, text, timestamptz) to service_role;
