from __future__ import annotations

import json
import math
import time
from pathlib import Path
from typing import Any, Literal

from app.config import Settings, get_settings
from app.rag.embeddings import DiskEmbeddingCache, create_embedder
from app.rag.store import DEFAULT_INDEX_DIR, HybridKBIndex

from .metrics import CaseEvalRecord, percentile
from .schemas import RetrievalGoldQuery

EVALS_DIR = Path(__file__).resolve().parent
RETRIEVAL_GOLD_PATH = EVALS_DIR / "datasets" / "retrieval_gold.jsonl"
ABLATION_MODES: tuple[Literal["keyword_only", "vector_only", "hybrid", "hybrid_reranked"], ...] = (
    "keyword_only",
    "vector_only",
    "hybrid",
    "hybrid_reranked",
)


def load_retrieval_gold(
    path: Path = RETRIEVAL_GOLD_PATH, limit: int | None = None
) -> list[RetrievalGoldQuery]:
    items = [
        RetrievalGoldQuery.model_validate(json.loads(line))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return items[:limit] if (limit is not None and limit > 0) else items


def recall_at_k(ranked_ids: list[str], relevant: dict[str, int], k: int) -> float:
    positives = {cid for cid, rel in relevant.items() if rel > 0}
    if not positives:
        return 1.0
    hits = set(ranked_ids[:k]) & positives
    return len(hits) / len(positives)


def reciprocal_rank(ranked_ids: list[str], relevant: dict[str, int], k: int = 10) -> float:
    positives = {cid for cid, rel in relevant.items() if rel > 0}
    if not positives:
        return 1.0
    for idx, cid in enumerate(ranked_ids[:k], start=1):
        if cid in positives:
            return 1.0 / idx
    return 0.0


def ndcg_at_k(ranked_ids: list[str], relevant: dict[str, int], k: int = 10) -> float:
    if not any(rel > 0 for rel in relevant.values()):
        return 1.0
    dcg = 0.0
    for idx, cid in enumerate(ranked_ids[:k], start=1):
        rel = max(0, int(relevant.get(cid, 0)))
        if rel > 0:
            dcg += ((2**rel) - 1) / math.log2(idx + 1)
    ideal_rels = sorted((max(0, int(r)) for r in relevant.values() if r > 0), reverse=True)[:k]
    idcg = sum(((2**rel) - 1) / math.log2(idx + 1) for idx, rel in enumerate(ideal_rels, start=1))
    return (dcg / idcg) if idcg > 0 else 0.0


def hit_rate_at_k(ranked_ids: list[str], relevant: dict[str, int], k: int = 10) -> float:
    positives = {cid for cid, rel in relevant.items() if rel > 0}
    if not positives:
        return 1.0
    return 1.0 if (set(ranked_ids[:k]) & positives) else 0.0


class KnowledgeCitationPlugin:
    """MetricRegistry plugin verifying deterministic knowledge-citation adherence and RAG hit telemetry."""

    name = "knowledge_citations"

    def evaluate(self, records: list[CaseEvalRecord]) -> dict[str, Any]:
        if not records:
            return {
                "cases_checked": 0,
                "cases_with_knowledge_citations": 0,
                "missing_knowledge_citation_cases": 0,
                "knowledge_citation_validity": None,
                "avg_pre_retrieved_chunks": 0.0,
                "avg_tool_retrieved_chunks": 0.0,
                "avg_retrieved_chunks": 0.0,
                "retrieval_fallback_counts": {},
            }
        valid_scores: list[float] = []
        pre_counts: list[int] = []
        tool_counts: list[int] = []
        total_counts: list[int] = []
        missing_cases = 0
        fallback_modes: dict[str, int] = {}
        for rec in records:
            score = rec.case_metrics.get("knowledge_citation_validity")
            if score is not None:
                valid_scores.append(float(score))
            if rec.case_metrics.get("knowledge_citations_missing"):
                missing_cases += 1
            dbg = rec.result.retrieval_debug
            if dbg:
                pre_counts.append(len(dbg.results))
                tool_counts.append(len(dbg.tool_results))
                all_ids = set(dbg.all_chunk_ids) | {r.chunk_id for r in dbg.results} | {r.chunk_id for r in dbg.tool_results}
                total_counts.append(len(all_ids))
                if dbg.fallback_reason:
                    fallback_modes[dbg.fallback_reason] = fallback_modes.get(dbg.fallback_reason, 0) + 1
            else:
                pre_counts.append(0)
                tool_counts.append(0)
                total_counts.append(0)
        return {
            "cases_checked": len(records),
            "cases_with_knowledge_citations": len(valid_scores),
            "missing_knowledge_citation_cases": missing_cases,
            "knowledge_citation_validity": (
                round(sum(valid_scores) / len(valid_scores), 4) if valid_scores else None
            ),
            "avg_pre_retrieved_chunks": round(sum(pre_counts) / len(pre_counts), 2),
            "avg_tool_retrieved_chunks": round(sum(tool_counts) / len(tool_counts), 2),
            "avg_retrieved_chunks": round(sum(total_counts) / len(total_counts), 2),
            "retrieval_fallback_counts": fallback_modes,
        }


def evaluate_single_ablation(
    index: HybridKBIndex,
    queries: list[RetrievalGoldQuery],
    *,
    mode: Literal["keyword_only", "vector_only", "hybrid", "hybrid_reranked"],
    embedder: Any,
    cache: DiskEmbeddingCache,
    rrf_k: int = 60,
) -> dict[str, Any]:
    r1: list[float] = []
    r3: list[float] = []
    r5: list[float] = []
    r10: list[float] = []
    mrrs: list[float] = []
    ndcgs: list[float] = []
    hits: list[float] = []
    latencies: list[float] = []
    negative_total = 0

    hits_before = cache.stats.hits
    misses_before = cache.stats.misses

    for q in queries:
        t0 = time.perf_counter()
        res = index.search(
            q.query,
            top_k=10,
            rrf_k=rrf_k,
            doc_types=q.doc_types or None,  # type: ignore[arg-type]
            mitre_ids=None,
            boost_mitre_ids=set(q.mitre_ids) if q.mitre_ids else None,
            ablation_mode=mode,
            embedder=embedder,
            embedding_cache=cache,
        )
        if embedder.model_id.startswith("local:") and res.fallback_reason == "embedding_error":
            raise RuntimeError("MiniLM search fell back during evaluation")
        lat_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(lat_ms)
        ranked = [item.chunk_id for item in res.results]

        if not any(v > 0 for v in q.relevant_chunks.values()):
            negative_total += 1
            continue

        r1.append(recall_at_k(ranked, q.relevant_chunks, 1))
        r3.append(recall_at_k(ranked, q.relevant_chunks, 3))
        r5.append(recall_at_k(ranked, q.relevant_chunks, 5))
        r10.append(recall_at_k(ranked, q.relevant_chunks, 10))
        mrrs.append(reciprocal_rank(ranked, q.relevant_chunks, 10))
        ndcgs.append(ndcg_at_k(ranked, q.relevant_chunks, 10))
        hits.append(hit_rate_at_k(ranked, q.relevant_chunks, 10))

    delta_hits = cache.stats.hits - hits_before
    delta_misses = cache.stats.misses - misses_before
    delta_total = delta_hits + delta_misses
    cache_hit_rate = round(delta_hits / delta_total, 4) if delta_total else 0.0

    def _mean(xs: list[float]) -> float:
        return round(sum(xs) / len(xs), 4) if xs else 0.0

    return {
        "mode": mode,
        "positive_queries": len(r1),
        "negative_queries": negative_total,
        "recall_at_1": _mean(r1),
        "recall_at_3": _mean(r3),
        "recall_at_5": _mean(r5),
        "recall_at_10": _mean(r10),
        "mrr": _mean(mrrs),
        "ndcg_at_10": _mean(ndcgs),
        "hit_rate": _mean(hits),
        "latency_p50_ms": percentile(latencies, 50),
        "latency_p95_ms": percentile(latencies, 95),
        "embedding_cache_hit_rate": cache_hit_rate,
    }


def run_retrieval_ablations(
    *,
    mode: Literal["fake", "live"] = "fake",
    limit: int | None = None,
    settings: Settings | None = None,
    index_dir: Path = DEFAULT_INDEX_DIR,
    queries_path: Path = RETRIEVAL_GOLD_PATH,
) -> dict[str, Any]:
    cfg = settings or get_settings()
    if mode == "live" and not cfg.gemini_api_key:
        raise RuntimeError("GEMINI_API_KEY is required when running retrieval evals in --mode live")
    if not queries_path.exists():
        raise RuntimeError(f"Retrieval gold dataset missing: {queries_path}")

    local = cfg.embedding_model == "local:all-MiniLM-L6-v2" and mode == "live"
    if local and index_dir == DEFAULT_INDEX_DIR:
        index_dir = EVALS_DIR.parent / cfg.rag_index_dir
    index = HybridKBIndex.load(index_dir)
    if index is None:
        raise RuntimeError(f"KB index missing in {index_dir}; run python -m app.rag.build_index first.")

    embedder = create_embedder(cfg, force_fake=(mode == "fake"))
    cache = DiskEmbeddingCache(
        EVALS_DIR / ".cache" / ("retrieval_live" if mode == "live" else "retrieval_fake")
    )
    queries = load_retrieval_gold(queries_path, limit=limit)

    ablations: dict[str, Any] = {}
    for abl in ABLATION_MODES:
        ablations[abl] = evaluate_single_ablation(
            index,
            queries,
            mode=abl,
            embedder=embedder,
            cache=cache,
            rrf_k=cfg.rag_rrf_k,
        )

    return {
        "eval_mode": mode,
        "embedding_model": embedder.model_id,
        "is_fake_embeddings": embedder.is_fake,
        "total_queries": len(queries),
        "ablations": ablations,
    }
