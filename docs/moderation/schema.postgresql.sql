-- Xom moderation and account platform schema (PostgreSQL 15+)
-- This is a backend migration blueprint. It is NOT wired to the existing Millida API yet.
-- Keep authentication credentials and provider tokens in the existing secret/auth service.
-- Never store plaintext passwords, access tokens, or raw payment data here.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS xom_accounts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  external_user_id TEXT NOT NULL UNIQUE,
  username TEXT NOT NULL,
  username_normalized TEXT NOT NULL UNIQUE,
  email_hash BYTEA,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'limited', 'suspended', 'banned', 'deleted')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS xom_roles (
  id SMALLSERIAL PRIMARY KEY,
  code TEXT NOT NULL UNIQUE CHECK (code IN ('player', 'helper', 'moderator', 'admin', 'owner')),
  description TEXT NOT NULL
);

INSERT INTO xom_roles(code, description) VALUES
 ('player','Обычный пользователь'),
 ('helper','Помощник сообщества'),
 ('moderator','Модератор'),
 ('admin','Администратор'),
 ('owner','Владелец платформы')
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS xom_account_roles (
  account_id UUID NOT NULL REFERENCES xom_accounts(id) ON DELETE CASCADE,
  role_id SMALLINT NOT NULL REFERENCES xom_roles(id),
  granted_by UUID REFERENCES xom_accounts(id),
  granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, role_id)
);

CREATE TABLE IF NOT EXISTS xom_rule_versions (
  id BIGSERIAL PRIMARY KEY,
  version TEXT NOT NULL UNIQUE,
  rules_hash TEXT NOT NULL,
  published_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  effective_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS xom_rule_acceptances (
  account_id UUID NOT NULL REFERENCES xom_accounts(id) ON DELETE CASCADE,
  rule_version_id BIGINT NOT NULL REFERENCES xom_rule_versions(id),
  accepted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, rule_version_id)
);

CREATE TABLE IF NOT EXISTS xom_moderation_cases (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  subject_account_id UUID NOT NULL REFERENCES xom_accounts(id),
  actor_account_id UUID REFERENCES xom_accounts(id),
  action TEXT NOT NULL CHECK (action IN (
    'warning','chat_mute','publish_restriction','content_remove',
    'server_ban','temporary_ban','permanent_ban','role_remove','case_dismissed'
  )),
  reason_code TEXT NOT NULL,
  reason_text TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active','expired','revoked','appealed','under_review')),
  starts_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  revoked_by UUID REFERENCES xom_accounts(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (expires_at IS NULL OR expires_at > starts_at),
  CHECK (action <> 'permanent_ban' OR expires_at IS NULL)
);

CREATE INDEX IF NOT EXISTS xom_cases_subject_created
  ON xom_moderation_cases(subject_account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS xom_cases_active_expiry
  ON xom_moderation_cases(subject_account_id, expires_at)
  WHERE status = 'active';

CREATE TABLE IF NOT EXISTS xom_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_account_id UUID REFERENCES xom_accounts(id),
  target_account_id UUID REFERENCES xom_accounts(id),
  target_content_id TEXT,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open','triaged','investigating','resolved','rejected')),
  assigned_to UUID REFERENCES xom_accounts(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at TIMESTAMPTZ,
  CHECK (target_account_id IS NOT NULL OR target_content_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS xom_reports_queue
  ON xom_reports(status, created_at DESC);

CREATE TABLE IF NOT EXISTS xom_report_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  report_id UUID NOT NULL REFERENCES xom_reports(id) ON DELETE CASCADE,
  evidence_type TEXT NOT NULL CHECK (evidence_type IN ('url','text','image_ref','file_ref','event_ref')),
  evidence_ref TEXT NOT NULL,
  submitted_by UUID REFERENCES xom_accounts(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS xom_appeals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  case_id UUID NOT NULL REFERENCES xom_moderation_cases(id),
  appellant_account_id UUID NOT NULL REFERENCES xom_accounts(id),
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open','reviewing','upheld','reduced','revoked','rejected')),
  reviewer_account_id UUID REFERENCES xom_accounts(id),
  decision_text TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS xom_moderation_audit (
  id BIGSERIAL PRIMARY KEY,
  actor_account_id UUID REFERENCES xom_accounts(id),
  action TEXT NOT NULL,
  target_account_id UUID REFERENCES xom_accounts(id),
  case_id UUID REFERENCES xom_moderation_cases(id),
  request_id TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS xom_audit_target_time
  ON xom_moderation_audit(target_account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS xom_audit_actor_time
  ON xom_moderation_audit(actor_account_id, created_at DESC);

-- Prevent accidental creation of moderation cases against the platform owner.
-- The API must ALSO enforce role hierarchy and authorization in a transaction.
CREATE OR REPLACE FUNCTION xom_prevent_owner_moderation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM xom_account_roles ar
    JOIN xom_roles r ON r.id = ar.role_id
    WHERE ar.account_id = NEW.subject_account_id AND r.code = 'owner'
  ) THEN
    RAISE EXCEPTION 'The platform owner account cannot be moderated by this workflow';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS xom_owner_moderation_guard ON xom_moderation_cases;
CREATE TRIGGER xom_owner_moderation_guard
  BEFORE INSERT OR UPDATE OF subject_account_id ON xom_moderation_cases
  FOR EACH ROW EXECUTE FUNCTION xom_prevent_owner_moderation();

-- Append-only intent: production DB role should have INSERT/SELECT only on audit,
-- and no UPDATE/DELETE. Configure grants for the actual backend DB roles at deployment.

COMMIT;
