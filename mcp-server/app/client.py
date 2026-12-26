from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from .config import MCPSettings

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_MANIFEST_PATH = REPO_ROOT / "contracts" / "knowledge_corpus.json"


class TriageIQApiClient:
    """HTTP bridge calling Next.js API routes & agent-service (holds zero DB credentials)."""

    def __init__(
        self,
        settings: MCPSettings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._injected_client = http_client

    def _client(self) -> tuple[httpx.AsyncClient, bool]:
        if self._injected_client is not None:
            return self._injected_client, False
        return httpx.AsyncClient(timeout=self.settings.mcp_request_timeout_s), True

    async def request_web(
        self,
        method: str,
        path: str,
        session_id: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        client, owns = self._client()
        url = f"{self.settings.triageiq_web_url}{path}"
        headers = {"x-demo-session": session_id}
        try:
            res = await client.request(method, url, headers=headers, params=params, json=json_body)
            res.raise_for_status()
            return res.json()
        finally:
            if owns:
                await client.aclose()

    async def search_knowledge(
        self,
        query: str,
        *,
        doc_types: list[str] | None = None,
        top_k: int = 5,
    ) -> dict[str, Any]:
        if self.settings.triageiq_agent_url and self.settings.agent_service_token:
            client, owns = self._client()
            try:
                res = await client.post(
                    f"{self.settings.triageiq_agent_url}/knowledge/search",
                    headers={"x-agent-token": self.settings.agent_service_token},
                    json={"query": query, "doc_types": doc_types, "top_k": top_k},
                )
                if res.status_code == 200:
                    return res.json()
            except Exception:
                pass
            finally:
                if owns:
                    await client.aclose()

        # Offline / local static manifest fallback
        if not CORPUS_MANIFEST_PATH.exists():
            return {"query": query, "mode": "unavailable", "results": []}
        manifest = json.loads(CORPUS_MANIFEST_PATH.read_text(encoding="utf-8"))
        terms = {t.lower() for t in query.split() if len(t) >= 2}
        scored: list[tuple[int, dict[str, Any]]] = []
        for doc in manifest.get("documents", []):
            if doc_types and doc.get("type") not in doc_types:
                continue
            for ch in doc.get("chunks", []):
                hay = f"{doc['doc_id']} {doc['title']} {' '.join(doc.get('mitre_ids', []))} {ch['section']} {ch['snippet']}".lower()
                hits = sum(1 for t in terms if t in hay)
                if hits > 0:
                    scored.append(
                        (
                            hits,
                            {
                                "doc_id": doc["doc_id"],
                                "chunk_id": ch["chunk_id"],
                                "title": doc["title"],
                                "doc_type": doc["type"],
                                "section": ch["section"],
                                "snippet": ch["snippet"],
                                "mitre_ids": doc.get("mitre_ids", []),
                                "score": float(hits),
                            },
                        )
                    )
        scored.sort(key=lambda item: item[0], reverse=True)
        return {
            "query": query,
            "mode": "static_manifest_keyword",
            "results": [item for _, item in scored[:top_k]],
        }

    def read_static_playbook(self, doc_id: str) -> dict[str, Any] | None:
        if not CORPUS_MANIFEST_PATH.exists():
            return None
        manifest = json.loads(CORPUS_MANIFEST_PATH.read_text(encoding="utf-8"))
        for doc in manifest.get("documents", []):
            if doc.get("doc_id") == doc_id:
                return doc
        return None

    async def audit_mcp_call(
        self,
        session_id: str,
        tool_name: str,
        outcome: str,
        detail: str,
        *,
        incident_id: str | None = None,
    ) -> None:
        try:
            await self.request_web(
                "POST",
                "/api/audit",
                session_id,
                json_body={
                    "actor": "mcp-client",
                    "action": f"mcp_{tool_name}",
                    "entityType": "mcp_tool",
                    "entityId": incident_id or session_id,
                    "incidentId": incident_id,
                    "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    "what": f"MCP {tool_name} ({outcome}): {detail}"[:480],
                },
            )
        except Exception:
            # Never fail an MCP read tool if best-effort audit write fails or local mode is active
            return None
