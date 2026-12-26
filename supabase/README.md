# Supabase Migrations

Database schema, audit triggers, and per-session isolation for TriageIQ.

## Migrations

1. **`001_initial_schema.sql`**
   - Creates core tables: `log_events`, `alerts`, `alert_events`, `incidents`, `incident_alerts`, `findings`, `finding_events`, `response_actions`, `audit_log`, and `verification_runs`.
   - Enforces `CHECK` constraints for event sources/types, rule IDs (`R1`–`R7`), severities (`Critical`, `High`, `Medium`, `Low`), incident statuses (`Open`, `Awaiting Approval`, `Contained`, `Resolved`, `Reopened`), action types/statuses, and follow-up batch labels.
   - Enables Row Level Security (RLS) on every table with default-deny for `anon` and `authenticated` roles (server routes use `SUPABASE_SERVICE_ROLE_KEY`).

2. **`002_audit_triggers.sql`**
   - Creates `public.record_status_audit()` and attaches `AFTER INSERT OR UPDATE OF status` triggers on `public.incidents` and `public.response_actions` so every status transition writes an immutable `public.audit_log` row.

3. **`003_harden_audit_trigger.sql`**
   - Switches `public.record_status_audit()` to `SECURITY INVOKER` and revokes `EXECUTE` from `public`, `anon`, and `authenticated` so it cannot be invoked over PostgREST RPC.

4. **`004_per_session_isolation.sql`**
   - Adds `public.demo_sessions` (RLS enabled) to track active demo sessions (`org`, `created_at`, `last_seen_at`).
   - Upgrades primary keys and foreign keys on all tenant-scoped tables to composite `(org, id)` keys with covering indexes so concurrent `demo-*` browser sessions never collide on IDs like `EVT-0001` or `INC-0046`.
   - Adds `public.cleanup_old_demo_sessions(max_age interval default interval '24 hours')` (`SECURITY INVOKER`, `SET search_path = ''`, execute revoked from `public`/`anon`/`authenticated`) to delete expired `demo-%` sessions without touching `template` or `acme-corp`.

5. **`005_live_sources.sql`**
   - Extends `log_events` with `source_kind` (`'synthetic' | 'github' | 'upload'`), `external_id`, `raw_payload` (jsonb), and `ingested_at`, plus a unique index on `(org, source_kind, external_id)` for idempotent live ingestion.
   - Widens `log_events.source` (`github`, `upload`) and `event_type` (`git_push`, `git_ref_deleted`, `git_ref_created`, `collaborator_added`, `repo_made_public`, `github_other`), and `alerts.rule_id` (`G1`–`G6`).
   - Drops `NOT NULL` on `ip`, `country`, and `device` for `log_events` and `alerts` since GitHub events do not supply endpoint telemetry.
   - Adds `mode` (`'demo' | 'live'`) on `alerts`, `incidents`, and `response_actions`, extends `response_actions.type` (`revoke_github_access`, `revert_force_push`, `rotate_credential`, `make_repo_private`), and creates `public.ingest_sources` with RLS enabled (default-deny for `anon`/`authenticated`).

6. **`006_ai_investigations.sql`**
   - Creates `public.ai_investigations` (`org`, `id`, `incident_id`, `mode`, `source`, `report` jsonb, `proposed_action` jsonb, `guardrail_notes` jsonb, `created_at`) with RLS enabled (default-deny for `anon`/`authenticated`) and cascading FK to `public.incidents`.
   - Updates `public.cleanup_old_demo_sessions()` to also purge `public.ai_investigations` rows when cleaning up expired `demo-%` sessions.
