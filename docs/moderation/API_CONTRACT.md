# Xom Moderation API contract

Status: implementation contract / backend handoff. This document does not claim that these routes are deployed.
Base path: `/launcher/moderation`
Authentication: reuse the existing Millida/Xom authenticated API session. The desktop client must never receive database credentials or moderation secrets.

## Identity and authorization
- Resolve the authenticated principal from the server-validated session. Never accept `actor_account_id`, role, owner status, or permissions from request JSON.
- Link the principal to `xom_accounts.external_user_id`; never create a second password store in the launcher.
- Roles are server-owned: `player < helper < moderator < admin < owner`. Enforce permissions on every request, not in UI visibility alone.
- Owner role must be granted only through a controlled out-of-band bootstrap or protected operator process. Do not expose a public endpoint that can grant owner.
- No moderator/admin action may suspend, ban, demote, or otherwise alter the owner account. Do not allow self-promotion.
- A moderator may not grant roles or perform actions at or above their own authority. Require a separate permission for role management.
- All mutations execute transactionally and append an audit record. Audit records must not be editable through the public API.

## Suggested endpoints

### Account directory
- `GET /accounts?query=&status=&limit=&cursor=` — admin/moderator search with bounded page size.
- `GET /accounts/{accountId}` — account profile, roles, active restrictions and moderation history. Return only fields required for moderation; do not expose email, IP address, tokens, or device identifiers by default.

### Moderation
- `POST /cases` — create a warning, mute, publication restriction, content removal, server ban, temporary ban, or permanent ban.
- `GET /accounts/{accountId}/cases` — list moderation history.
- `POST /cases/{caseId}/revoke` — revoke an active case with a mandatory reason.
- `GET /cases/{caseId}` — case details subject to authorization.

Example request:
```json
{
  "subjectAccountId": "UUID",
  "action": "temporary_ban",
  "reasonCode": "account_theft",
  "reasonText": "Краткое объяснение решения",
  "expiresAt": "2027-01-01T00:00:00Z",
  "reportId": "UUID"
}
```
The server derives the actor from the session, validates the role hierarchy, validates the reason and expiry, checks that the target is not the owner, writes the case and audit event in one transaction, then returns the case ID and effective restriction.

### Reports and appeals
- `POST /reports` — submit a user/content report.
- `GET /reports?status=&cursor=` — moderation queue.
- `POST /reports/{reportId}/assign` — assign to an authorized reviewer.
- `POST /reports/{reportId}/resolve` — resolve/reject with a reason.
- `POST /cases/{caseId}/appeals` — submit an appeal by the affected account.
- `GET /appeals?status=&cursor=` — authorized review queue.
- `POST /appeals/{appealId}/decision` — uphold, reduce, revoke or reject. Prefer a reviewer different from the original decision-maker.

### Rules acceptance
- `GET /rules/current` — published version, effective date and content hash.
- `POST /rules/accept` — record acceptance for the authenticated account and exact version.
- Require re-acceptance when a materially updated version becomes effective, subject to legal review.

### Age-restricted content
- `GET /age-assurance/status` — return only whether access is granted, denied or pending.
- `POST /age-assurance/session` — start an approved age-assurance flow.
- Gate every 18+ listing, download, preview, publication and direct content URL on the server. Hiding a UI tab is not access control.
- Do not trust a self-declared birth date or an "I'm 18" checkbox as age verification. Select a lawful age-assurance provider for target jurisdictions, minimize retained data, and store only the result/status and provider reference where possible.
- Deny access by default if age assurance is unavailable, expired or inconclusive. Keep adult content out of general search, public previews, avatars and notifications.

## Error model
Use stable machine-readable codes: `AUTH_REQUIRED`, `FORBIDDEN`, `NOT_FOUND`, `INVALID_REASON`, `INVALID_EXPIRY`, `OWNER_PROTECTED`, `ALREADY_REVOKED`, `RATE_LIMITED`, `APPEAL_CLOSED`.
Do not disclose whether a private account exists to unauthorized callers.

## Mandatory security controls
- TLS, strict session validation, CSRF protection where applicable, rate limits and request size limits.
- Parameterized SQL only; no SQL built from user input.
- Server-side input validation and output filtering.
- Idempotency keys for ban/revoke/report mutation requests to prevent duplicate actions on retries.
- Audit actor, target, action, reason code, case/report IDs, timestamp and request ID. Never log passwords, tokens, private messages or raw age-verification documents.
- Restrict evidence access; use private object storage, short-lived signed URLs and retention/deletion rules.
- Add integration tests for privilege escalation, moderator hierarchy, owner protection, expired bans, concurrent appeals, duplicate requests and unauthorized account enumeration.
- Apply active account restrictions at API authorization and at every integrated game server. A launcher-only check can be bypassed by a modified client.
- Define retention, appeal, deletion and incident-response policies before production deployment.

## Deployment notes
The PostgreSQL schema in `schema.postgresql.sql` is a starting migration, not a complete production deployment. Review it against the existing API's database conventions, migration runner, identity model and hosting provider before applying it. The launcher must call the authenticated API; it must never connect directly to PostgreSQL.
