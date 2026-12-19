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
