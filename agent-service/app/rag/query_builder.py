from __future__ import annotations

import re

from app.schemas import IncidentBundle

_SENSITIVE_PATH_RE = re.compile(r"\b(payroll|hr|legal|salary|main|master|forced)\b", re.I)


def build_structured_query(bundle: IncidentBundle) -> tuple[str, set[str], set[str]]:
    """
    Constructs a safe, structured RAG query strictly from deterministic rule IDs,
    MITRE technique IDs, normalized event types, and action candidate types—never raw free-text
    user/device/status logs—eliminating indirect injection and live-PII leakage in embeddings.
    """
    tokens: list[str] = []
    mitre_ids: set[str] = set()
    tags: set[str] = set()

    for alert in bundle.alerts:
        tokens.append(f"{alert.rule_id} {alert.rule_name}")
        mitre_ids.add(alert.mitre_id)
        tags.add(f"rule-{alert.rule_id.lower()}")
        tokens.append(f"{alert.mitre_id} {alert.mitre_name}")

    ev_types = sorted({e.type for e in bundle.events})
    if ev_types:
        tokens.append("events: " + " ".join(ev_types))
        tags.update(t.lower().replace("_", "-") for t in ev_types)

    for ev in bundle.events:
        if ev.resource:
            for match in _SENSITIVE_PATH_RE.findall(ev.resource):
                low = match.lower()
                tags.add(low)
                if low not in tokens:
                    tokens.append(low)

    for cand in bundle.action_candidates:
        act = cand.action_type.value
        tokens.append(act)
        tags.add(act.replace("_", "-"))

    if bundle.follow_up:
        tokens.append(f"verification {bundle.follow_up.verdict}")
        if bundle.follow_up.rule_id:
            tokens.append(bundle.follow_up.rule_id)
            tags.add(f"rule-{bundle.follow_up.rule_id.lower()}")

    if bundle.incident.repos or any(t.startswith("git_") for t in ev_types):
        tags.add("github")
        tokens.append("github repository")

    query = " | ".join(dict.fromkeys(tokens)) or f"{bundle.incident.severity} security incident triage"
    return query, mitre_ids, tags
