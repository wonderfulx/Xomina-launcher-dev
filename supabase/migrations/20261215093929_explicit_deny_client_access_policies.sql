create policy "deny_client_access" on private.user_roles
  for all to anon, authenticated using (false) with check (false);
create policy "deny_client_access" on private.moderation_reports
  for all to anon, authenticated using (false) with check (false);
create policy "deny_client_access" on private.moderation_actions
  for all to anon, authenticated using (false) with check (false);
create policy "deny_client_access" on private.audit_events
  for all to anon, authenticated using (false) with check (false);
