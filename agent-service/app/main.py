from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import queue
import threading
import time
from collections.abc import AsyncGenerator
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from sse_starlette.sse import EventSourceResponse

from .config import Settings, get_settings
from .graph import AgentOrchestrator
from .llm import create_gemini_chat_model
from .rag.store import RAGRetrieverService
from .schemas import (
    HealthResponse,
    IncidentBundle,
    InvestigationResult,
    KnowledgeSearchRequest,
    KnowledgeSearchResponse,
    ResumeRequest,
    ResumeResponse,
)


class TTLCache:
    def __init__(self, ttl_seconds: int = 600, max_entries: int = 256) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._store: dict[str, tuple[float, InvestigationResult]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> InvestigationResult | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None
            expires_at, result = entry
            if now >= expires_at:
                del self._store[key]
                return None
            return result.model_copy(update={"cached": True})

    def set(self, key: str, value: InvestigationResult) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._store) >= self.max_entries:
                oldest = min(self._store.items(), key=lambda item: item[1][0])[0]
                del self._store[oldest]
            self._store[key] = (now + self.ttl_seconds, value)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


class SlidingWindowRateLimiter:
    def __init__(self, max_per_minute: int = 12) -> None:
        self.max_per_minute = max(1, max_per_minute)
        self._buckets: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            timestamps = [t for t in self._buckets.get(key, []) if t > cutoff]
            if len(timestamps) >= self.max_per_minute:
                retry_after = max(1, math.ceil((timestamps[0] + 60.0) - now))
                self._buckets[key] = timestamps
                return False, retry_after
            timestamps.append(now)
            self._buckets[key] = timestamps
            return True, 0

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()


def hash_bundle(bundle: IncidentBundle) -> str:
    canonical = json.dumps(bundle.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_app(
    settings: Settings | None = None,
    model: Any | None = None,
    orchestrator: AgentOrchestrator | None = None,
    retriever: RAGRetrieverService | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    resolved_model = model if model is not None else create_gemini_chat_model(cfg)
    active_retriever = retriever or RAGRetrieverService(cfg, chat_model=resolved_model)
    engine = orchestrator or AgentOrchestrator(cfg, model=resolved_model, retriever=active_retriever)
    cache = TTLCache(ttl_seconds=cfg.agent_cache_ttl_seconds)
    session_limiter = SlidingWindowRateLimiter(max_per_minute=cfg.agent_max_requests_per_minute)
    global_limiter = SlidingWindowRateLimiter(
        max_per_minute=max(cfg.agent_max_requests_per_minute * 4, 24)
    )

    app = FastAPI(title="TriageIQ AI Investigator", version="0.1.0")
    logger = logging.getLogger("triageiq.agent")
    if model is None and not cfg.gemini_model:
        logger.warning("model_not_configured: GEMINI_MODEL environment variable is not set.")
    app.state.orchestrator = engine
    app.state.retriever = active_retriever
    app.state.cache = cache
    app.state.session_limiter = session_limiter
    app.state.global_limiter = global_limiter

    def require_agent_token(
        x_agent_token: str | None = Header(default=None, alias="x-agent-token"),
    ) -> None:
        expected = cfg.agent_service_token
        if not expected or not x_agent_token or not hmac.compare_digest(x_agent_token, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing x-agent-token")

    def enforce_rate_limits(session_key: str) -> None:
        ok_sess, retry_sess = session_limiter.check(f"sess:{session_key}")
        ok_glob, retry_glob = global_limiter.check("global")
        if not ok_sess or not ok_glob:
            retry_after = max(retry_sess, retry_glob, 1)
            raise HTTPException(
                status_code=429,
                detail="AI busy: rate limit exceeded. Showing template summary fallback.",
                headers={"Retry-After": str(retry_after)},
            )

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        if resolved_model is None and not cfg.gemini_model:
            return HealthResponse(
                ok=False,
                model=None,
                llm_configured=False,
                allow_live_data=cfg.llm_allow_live_data,
                error_code="model_not_configured",
                message="GEMINI_MODEL environment variable is not configured.",
            )
        if engine.last_model_error == "model_not_found":
            return HealthResponse(
                ok=False,
                model=cfg.gemini_model,
                llm_configured=False,
                allow_live_data=cfg.llm_allow_live_data,
                error_code="model_not_found",
                message="Configured GEMINI_MODEL was rejected as not found.",
            )
        if resolved_model is None:
            return HealthResponse(
                ok=True,
                model=cfg.gemini_model,
                llm_configured=False,
                allow_live_data=cfg.llm_allow_live_data,
                error_code="llm_not_configured",
                message="GEMINI_API_KEY is unset; deterministic template mode active.",
            )
        return HealthResponse(
            ok=True,
            model=cfg.gemini_model,
            llm_configured=True,
            allow_live_data=cfg.llm_allow_live_data,
            error_code=None,
            message=None,
        )

    def _require_model_configured() -> None:
        if resolved_model is None and not cfg.gemini_model:
            raise HTTPException(
                status_code=503,
                detail={
                    "error_code": "model_not_configured",
                    "message": "GEMINI_MODEL environment variable is required.",
                },
            )

    @app.post(
        "/investigate",
        response_model=InvestigationResult,
        dependencies=[Depends(require_agent_token)],
    )
    def investigate(bundle: IncidentBundle) -> InvestigationResult:
        _require_model_configured()
        cache_key = hash_bundle(bundle)
        cached = cache.get(cache_key)
        if cached is not None:
            return cached

        enforce_rate_limits(bundle.session_org)
        result = engine.investigate(bundle)
        if result.source == "gemini":
            cache.set(cache_key, result)
        return result

    @app.post("/investigate/stream", dependencies=[Depends(require_agent_token)])
    async def investigate_stream(bundle: IncidentBundle) -> EventSourceResponse:
        _require_model_configured()
        cache_key = hash_bundle(bundle)
        cached = cache.get(cache_key)
        if cached is None:
            enforce_rate_limits(bundle.session_org)

        event_q: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue()

        def _emit(event_name: str, payload: dict[str, Any]) -> None:
            event_q.put((event_name, payload))

        def _worker() -> None:
            try:
                if cached is not None:
                    _emit(
                        "step_started",
                        {"node": "cache", "label": "Returning cached AI investigation"},
                    )
                    _emit("final_result", cached.model_dump(mode="json"))
                    return
                res = engine.investigate(bundle, emit=_emit)
                if res.source == "gemini":
                    cache.set(cache_key, res)
                _emit("final_result", res.model_dump(mode="json"))
            except Exception as exc:
                _emit("error", {"message": f"Investigation stream error ({type(exc).__name__})"})
            finally:
                event_q.put(None)

        threading.Thread(target=_worker, daemon=True).start()

        async def _generator() -> AsyncGenerator[dict[str, str], None]:
            import asyncio

            while True:
                item = await asyncio.to_thread(event_q.get)
                if item is None:
                    break
                ev_name, payload = item
                yield {"event": ev_name, "data": json.dumps(payload, default=str)}

        return EventSourceResponse(_generator())

    @app.post("/resume", response_model=ResumeResponse, dependencies=[Depends(require_agent_token)])
    def resume(req: ResumeRequest) -> ResumeResponse:
        res = engine.resume(req.thread_id, req.decision, req.decided_by, follow_up=req.follow_up)
        return ResumeResponse(**res)

    @app.post(
        "/knowledge/search",
        response_model=KnowledgeSearchResponse,
        dependencies=[Depends(require_agent_token)],
    )
    def knowledge_search(req: KnowledgeSearchRequest) -> KnowledgeSearchResponse:
        return active_retriever.search(
            req.query,
            top_k=req.top_k,
            doc_types=req.doc_types,
            mitre_ids=req.mitre_ids,
            ablation_mode=req.ablation_mode,
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Any, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers or {},
        )

    return app


app = create_app()
