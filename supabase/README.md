# Xomina Supabase backend

Project reference: `icyeudgyojugijrqwkpd` (EU North).

## Contents

- `migrations/`: database security foundation and server-only moderation RPCs.
- `functions/submit-moderation-report/`: authenticated report intake, capped request body, category/target validation, and 10 reports per user per hour.
- `functions/moderate-report/`: authenticated moderation endpoint. The database checks active roles and applies role hierarchy before writing the action and audit event.

## Security model

- Moderation data lives in the non-exposed `private` schema with RLS enabled and forced.
- `anon` and `authenticated` have no direct table access.
- SECURITY DEFINER RPCs are executable only by `service_role`; Edge Functions authenticate the caller with Supabase Auth first, then use the server-side secret key.
- Never put a Supabase secret/service-role key in the launcher, browser bundle, APK, or EXE.
- No moderator/owner account is bootstrapped by migrations. Initial role provisioning must be performed by a trusted operator after confirming the intended Supabase Auth user UUID.

## Current integration boundary

The existing launcher login uses the Millida/Xom account API. These endpoints currently authenticate Supabase Auth users; they are not yet wired to Millida access tokens. Do not pass a Millida token as a Supabase JWT. A trusted server-side identity bridge is still required before launcher users can submit reports or staff can use moderation from the Xomina client.

## Deployment

After linking the project, apply migrations in order and deploy the functions with the checked-in config:

```sh
supabase link --project-ref icyeudgyojugijrqwkpd
supabase db push
supabase functions deploy submit-moderation-report
supabase functions deploy moderate-report
```
