create schema if not exists private;

revoke all on schema private from public, anon, authenticated;
grant usage on schema private to service_role;

create table if not exists private.user_roles (
  id uuid primary key default gen_random_uuid(),
  issuer text not null check (issuer ~ '^[a-z][a-z0-9_-]{1,31}$'),
  subject text not null check (length(subject) between 1 and 200),
  role text not null check (role in ('owner', 'admin', 'moderator', 'support')),
  granted_by_issuer text not null check (issuer ~ '^[a-z][a-z0-9_-]{1,31}$'),
  granted_by_subject text not null check (length(granted_by_subject) between 1 and 200),
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  check (revoked_at is null or revoked_at >= created_at)
);

create unique index if not exists user_roles_one_active_grant
  on private.user_roles (issuer, subject, role)
  where revoked_at is null;
create index if not exists user_roles_subject_active
  on private.user_roles (issuer, subject)
  where revoked_at is null;

create table if not exists private.moderation_reports (
  id uuid primary key default gen_random_uuid(),
  reporter_issuer text not null check (reporter_issuer ~ '^[a-z][a-z0-9_-]{1,31}$'),
  reporter_subject text not null check (length(reporter_subject) between 1 and 200),
  target_issuer text not null check (target_issuer ~ '^[a-z][a-z0-9_-]{1,31}$'),
  target_subject text not null check (length(target_subject) between 1 and 200),
  category text not null check (category in ('harassment', 'threats', 'minor_safety', 'sexual_exploitation', 'drugs', 'terrorism', 'spam', 'other')),
  details text not null default '' check (length(details) <= 2000),
  status text not null default 'open' check (status in ('open', 'triaged', 'actioned', 'rejected')),
  assigned_to_issuer text,
  assigned_to_subject text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((assigned_to_issuer is null) = (assigned_to_subject is null))
);
create index if not exists moderation_reports_status_created
  on private.moderation_reports (status, created_at desc);
create index if not exists moderation_reports_target
  on private.moderation_reports (target_issuer, target_subject, created_at desc);

create table if not exists private.moderation_actions (
  id uuid primary key default gen_random_uuid(),
  report_id uuid references private.moderation_reports(id) on delete restrict,
  actor_issuer text not null check (actor_issuer ~ '^[a-z][a-z0-9_-]{1,31}$'),
  actor_subject text not null check (length(actor_subject) between 1 and 200),
  target_issuer text not null check (target_issuer ~ '^[a-z][a-z0-9_-]{1,31}$'),
  target_subject text not null check (length(target_subject) between 1 and 200),
  action text not null check (action in ('warn', 'mute', 'temporary_ban', 'permanent_ban', 'content_restriction', 'account_restriction', 'revoke')),
  reason text not null check (length(reason) between 1 and 1000),
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  check (expires_at is null or expires_at > created_at)
);
create index if not exists moderation_actions_target
  on private.moderation_actions (target_issuer, target_subject, created_at desc);

create table if not exists private.audit_events (
  id uuid primary key default gen_random_uuid(),
  actor_issuer text not null check (actor_issuer ~ '^[a-z][a-z0-9_-]{1,31}$'),
  actor_subject text not null check (length(actor_subject) between 1 and 200),
  event_type text not null check (length(event_type) between 1 and 100),
  target_issuer text,
  target_subject text,
  request_id text check (request_id is null or length(request_id) <= 128),
  metadata jsonb not null default '{}'::jsonb check (jsonb_typeof(metadata) = 'object'),
  created_at timestamptz not null default now()
);
create index if not exists audit_events_actor_created
  on private.audit_events (actor_issuer, actor_subject, created_at desc);
create index if not exists audit_events_target_created
  on private.audit_events (target_issuer, target_subject, created_at desc);

alter table private.user_roles enable row level security;
alter table private.user_roles force row level security;
alter table private.moderation_reports enable row level security;
alter table private.moderation_reports force row level security;
alter table private.moderation_actions enable row level security;
alter table private.moderation_actions force row level security;
alter table private.audit_events enable row level security;
alter table private.audit_events force row level security;

revoke all on all tables in schema private from public, anon, authenticated;
grant select, insert, update, delete on private.user_roles to service_role;
grant select, insert, update, delete on private.moderation_reports to service_role;
grant select, insert, update, delete on private.moderation_actions to service_role;
grant select, insert on private.audit_events to service_role;
