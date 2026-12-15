alter table private.user_roles
  drop constraint if exists user_roles_check;
alter table private.user_roles
  add constraint user_roles_granted_by_issuer_format
  check (granted_by_issuer ~ '^[a-z][a-z0-9_-]{1,31}$');
