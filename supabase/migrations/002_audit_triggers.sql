-- 002_audit_triggers.sql
-- Enforces automatic audit_log writes whenever incident or response_action statuses are inserted or changed.
-- Pinned search_path prevents search_path hijacking warnings in Supabase security advisors.

create or replace function public.record_status_audit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor text;
  v_action text;
  v_what text;
begin
  if tg_op = 'UPDATE' and old.status is not distinct from new.status then
    return new;
  end if;

  if tg_table_name = 'incidents' then
    v_actor := 'triageiq';
    if tg_op = 'INSERT' then
      v_action := 'incident_created';
      v_what := format('Incident created: %s (%s, %s%% confidence) [%s]', new.title, new.severity, new.confidence, new.status);
    else
      v_action := 'incident_status_changed';
      v_what := format('Incident status changed from %s to %s', old.status, new.status);
    end if;

    insert into public.audit_log (org, ts, actor, action, entity_type, entity_id, incident_id, details)
    values (
      new.org,
      coalesce(new.updated_at, now()),
      v_actor,
      v_action,
      'incident',
      new.id,
      new.id,
      jsonb_build_object(
        'what', v_what,
        'from_status', case when tg_op = 'UPDATE' then old.status else null end,
        'to_status', new.status,
        'severity', new.severity,
        'reopened_count', new.reopened_count
      )
    );
  elsif tg_table_name = 'response_actions' then
    v_actor := coalesce(new.decided_by, 'triageiq');
    if tg_op = 'INSERT' then
      v_action := 'action_proposed';
      v_what := format('Recommended action proposed: %s', new.title);
    else
      v_action := 'action_status_changed';
      v_what := format('Action %s transitioned from %s to %s', new.title, old.status, new.status);
    end if;

    insert into public.audit_log (org, ts, actor, action, entity_type, entity_id, incident_id, action_id, details)
    values (
      new.org,
      coalesce(new.executed_at, new.decided_at, new.requested_at, now()),
      v_actor,
      v_action,
      'response_action',
      new.id,
      new.incident_id,
      new.id,
      jsonb_build_object(
        'what', v_what,
        'from_status', case when tg_op = 'UPDATE' then old.status else null end,
        'to_status', new.status,
        'type', new.type,
        'steps', new.steps,
        'decided_by', new.decided_by
      )
    );
  end if;

  return new;
end;
$$;

drop trigger if exists trg_incidents_status_audit on public.incidents;
create trigger trg_incidents_status_audit
after insert or update of status on public.incidents
for each row execute function public.record_status_audit();

drop trigger if exists trg_response_actions_status_audit on public.response_actions;
create trigger trg_response_actions_status_audit
after insert or update of status on public.response_actions
for each row execute function public.record_status_audit();
