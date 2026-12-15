create or replace function public.submit_moderation_report(
  p_target_issuer text,
  p_target_subject text,
  p_category text,
  p_details text default ''
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_reporter uuid;
  v_report_id uuid;
  v_details text;
  v_recent_count integer;
begin
  v_reporter := auth.uid();
  if v_reporter is null then
    raise exception using errcode = '28000', message = 'authentication required';
  end if;

  if p_target_issuer is null
     or p_target_issuer !~ '^[a-z][a-z0-9_-]{1,31}$'
     or p_target_issuer <> 'millida'
     or p_target_subject is null
     or length(p_target_subject) < 1
     or length(p_target_subject) > 200 then
    raise exception using errcode = '22023', message = 'invalid report target';
  end if;

  if p_category not in (
    'harassment', 'threats', 'minor_safety',
    'sexual_exploitation', 'drugs', 'terrorism', 'spam', 'other'
  ) then
    raise exception using errcode = '22023', message = 'invalid report category';
  end if;

  v_details := pg_catalog.btrim(coalesce(p_details, ''));
  if pg_catalog.length(v_details) > 2000 then
    raise exception using errcode = '22023', message = 'report details too long';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_reporter::text, 0)
  );

  select pg_catalog.count(*)::integer
    into v_recent_count
    from private.moderation_reports
   where reporter_issuer = 'supabase'
     and reporter_subject = v_reporter::text
     and created_at > pg_catalog.now() - interval '1 hour';

  if v_recent_count >= 10 then
    raise exception using errcode = 'P0001', message = 'report rate limit exceeded';
  end if;

  insert into private.moderation_reports (
    reporter_issuer, reporter_subject,
    target_issuer, target_subject,
    category, details
  ) values (
    'supabase', v_reporter::text,
    p_target_issuer, p_target_subject,
    p_category, v_details
  )
  returning id into v_report_id;

  return v_report_id;
end;
$function$;

revoke all on function public.submit_moderation_report(text, text, text, text) from public, anon;
grant execute on function public.submit_moderation_report(text, text, text, text) to authenticated;
