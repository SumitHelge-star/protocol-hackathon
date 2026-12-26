from __future__ import annotations

from typing import Any

from langchain_core.tools import tool

from .schemas import IncidentBundle

MOCK_IP_REPUTATION: dict[str, dict[str, Any]] = {
    "185.220.101.47": {
        "reputation": "malicious_tor_exit",
        "asn": "AS205100",
        "country": "RO",
        "notes": "Known public Tor exit node frequently used for credential stuffing.",
    },
    "103.21.58.14": {
        "reputation": "benign_corporate_isp",
        "asn": "AS55836",
        "country": "IN",
        "notes": "Typical residential/office broadband observed in user baseline.",
    },
    "198.51.100.77": {
        "reputation": "suspicious_scanner",
        "asn": "AS64512",
        "country": "NL",
        "notes": "Anonymous VPS range associated with credential guessing.",
    },
}

MITRE_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "summary": "Repeated authentication attempts to gain valid credentials.",
    },
    "T1110.001": {
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "summary": "Low-volume credential guessing against an account.",
    },
    "T1110.003": {
        "name": "Password Spraying",
        "tactic": "Credential Access",
        "summary": "Trying common passwords across many accounts from one source.",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Persistence / Initial Access",
        "summary": "Using legitimate or compromised account credentials.",
    },
    "T1005": {
        "name": "Data from Local System",
        "tactic": "Collection",
        "summary": "Accessing sensitive files stored on local/file-server systems.",
    },
    "T1098": {
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "summary": "Modifying permissions, collaborators, or visibility to maintain access.",
    },
    "T1098.005": {
        "name": "Device Registration",
        "tactic": "Persistence",
        "summary": "Registering an adversary-controlled MFA device to keep access.",
    },
    "T1195.002": {
        "name": "Compromise Software Supply Chain",
        "tactic": "Initial Access",
        "summary": "Manipulating source repositories or default branches.",
    },
    "T1070": {
        "name": "Indicator Removal",
        "tactic": "Defense Evasion",
        "summary": "Deleting branches, tags, or logs to hide malicious changes.",
    },
    "T1552.001": {
        "name": "Credentials In Files",
        "tactic": "Credential Access",
        "summary": "Exposed secret keys or tokens committed into repository files.",
    },
}


def build_bundle_tools(
    bundle: IncidentBundle,
    retriever: Any | None = None,
    retrieved_collector: dict[str, dict[str, Any]] | None = None,
) -> list[Any]:
    """Creates read-only LangChain tools scoped strictly to the in-memory IncidentBundle and KB index."""

    @tool
    def query_events(
        user: str | None = None,
        event_type: str | None = None,
        ip: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Query read-only log events inside the incident bundle with optional filters."""
        capped_limit = max(1, min(limit, 50))
        results: list[dict[str, Any]] = []
        for ev in bundle.events:
            if user and ev.user != user:
                continue
            if event_type and ev.type != event_type:
                continue
            if ip and ev.ip != ip:
                continue
            results.append(ev.model_dump())
            if len(results) >= capped_limit:
                break
        return results

    @tool
    def get_user_baseline(user: str) -> dict[str, Any]:
        """Retrieve known baseline IPs, countries, and devices for a user from the bundle."""
        baseline = bundle.baselines.get(user)
        if not baseline:
            return {"user": user, "known": False, "ips": [], "countries": [], "devices": []}
        return {"user": user, "known": True, **baseline.model_dump()}

    @tool
    def lookup_ip_reputation(ip: str) -> dict[str, Any]:
        """Look up static mock threat-intel reputation for an IP (no external network call)."""
        if not ip:
            return {"ip": ip, "reputation": "none", "notes": "No IP associated with event."}
        entry = MOCK_IP_REPUTATION.get(ip)
        if entry:
            return {"ip": ip, **entry}
        if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.16."):
            return {
                "ip": ip,
                "reputation": "internal_private",
                "notes": "RFC1918 internal address.",
            }
        return {"ip": ip, "reputation": "unknown", "notes": "No static threat-intel match."}

    @tool
    def get_mitre_technique(technique_id: str) -> dict[str, Any]:
        """Look up static MITRE ATT&CK technique metadata by ID (e.g. T1110, T1098.005)."""
        item = MITRE_TECHNIQUES.get(technique_id)
        if not item:
            return {"technique_id": technique_id, "found": False}
        return {"technique_id": technique_id, "found": True, **item}

    @tool
    def list_alerts(incident_id: str | None = None) -> list[dict[str, Any]]:
        """List deterministic alerts included in this incident bundle."""
        if incident_id and incident_id != bundle.incident.id:
            return []
        return [a.model_dump() for a in bundle.alerts]

    @tool
    def search_knowledge(
        query: str,
        doc_types: list[str] | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        """
        Read-only search across TriageIQ ATT&CK techniques, response playbooks, and past incidents.
        Returns ranked chunks with doc_id, chunk_id, title, doc_type, section, snippet, and scores.
        """
        if retriever is None:
            return []
        valid_types = {"attack_technique", "playbook", "past_incident"}
        filtered_types = [t for t in (doc_types or []) if t in valid_types] or None
        k = max(1, min(int(top_k), 10))
        res = retriever.search(query, doc_types=filtered_types, top_k=k)
        out: list[dict[str, Any]] = []
        for item in res.results:
            d = {
                "doc_id": item.doc_id,
                "chunk_id": item.chunk_id,
                "title": item.title,
                "doc_type": item.doc_type,
                "section": item.section,
                "snippet": item.snippet,
                "text": item.snippet,
                "url": item.url,
                "bm25_score": item.bm25_score,
                "vector_score": item.vector_score,
                "rrf_score": item.rrf_score,
                "rerank_score": item.rerank_score,
                "tags": list(item.tags),
                "mitre_ids": list(item.mitre_ids),
            }
            if retrieved_collector is not None:
                retrieved_collector[item.chunk_id] = d
            out.append(d)
        return out

    return [
        query_events,
        get_user_baseline,
        lookup_ip_reputation,
        get_mitre_technique,
        list_alerts,
        search_knowledge,
    ]
