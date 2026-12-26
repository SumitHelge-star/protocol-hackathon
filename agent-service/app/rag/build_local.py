"""Build and validate the local semantic index without a Gemini request."""

import json
from pathlib import Path

from app.config import Settings
from app.rag.embeddings import DiskEmbeddingCache, create_embedder
from app.rag.local_minilm import MODEL
from app.rag.store import HybridKBIndex, RAGRetrieverService
from evals.retrieval_eval import ABLATION_MODES, evaluate_single_ablation, load_retrieval_gold

ROOT = Path(__file__).resolve().parents[2]
INDEX = ROOT / ".cache" / "minilm-index"


def main():
    cfg = Settings(
        _env_file=None,
        EMBEDDING_MODEL=MODEL,
        EMBEDDING_DIM=384,
        RAG_INDEX_DIR=str(INDEX),
        RAG_ENABLED=True,
        RERANKER="deterministic",
        RAG_EMBEDDING_CACHE_DIR=str(INDEX / "cache"),
    )
    emb = create_embedder(cfg)
    cache = DiskEmbeddingCache(INDEX / "cache")
    built = HybridKBIndex.build_and_save(
        kb_dir=ROOT / "kb", index_dir=INDEX, embedder=emb, embedding_cache=cache
    )
    service = RAGRetrieverService(cfg)
    idx = service.get_index()
    if not idx or not built.chunks or len(idx.vectors) != len(built.chunks) or emb.is_fake:
        raise RuntimeError("Incomplete MiniLM index")
    probe = service.search(
        "Repeated authentication failures followed by an unusual successful login"
    )
    if probe.fallback_reason or not probe.results or probe.mode != "hybrid_reranked":
        raise RuntimeError(f"Hybrid probe failed: {probe.fallback_reason}")
    print(idx.embedding_model, len(idx.vectors), "chunks", probe.mode, flush=True)
    queries = load_retrieval_gold()
    results = {}
    for mode in ABLATION_MODES:
        stats = evaluate_single_ablation(idx, queries, mode=mode, embedder=emb, cache=cache)
        print(mode, stats, flush=True)
        results[mode] = stats
    report = dict(
        model=emb.model_id, chunks=len(idx.vectors), queries=len(queries), metrics=results
    )
    (INDEX / "retrieval.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
