-- 003_harden_audit_trigger.sql
-- Revoke public/anon/authenticated execute on trigger function and use SECURITY INVOKER
-- so record_status_audit() is never callable via PostgREST RPC.

alter function public.record_status_audit() security invoker;
revoke all on function public.record_status_audit() from public, anon, authenticated;
