import numpy as np
import pytest

from app.config import Settings
from app.rag.embeddings import create_embedder
from app.rag.local_minilm import MODEL, MiniLM
from app.rag.store import HybridKBIndex, RAGRetrieverService


def test_opt_in_local_model():
    cfg = Settings(_env_file=None, EMBEDDING_MODEL=MODEL, GEMINI_API_KEY=None)
    assert isinstance(create_embedder(cfg), MiniLM)
    assert create_embedder(cfg, force_fake=True).is_fake


def test_local_semantic_retrieval(tmp_path):
    cfg = Settings(
        _env_file=None,
        EMBEDDING_MODEL=MODEL,
        GEMINI_API_KEY=None,
        RAG_INDEX_DIR=str(tmp_path),
        RAG_EMBEDDING_CACHE_DIR=str(tmp_path / "cache"),
        RERANKER="deterministic",
        RAG_ENABLED=True,
    )
    service = RAGRetrieverService(cfg)
    try:
        a, b, c = np.asarray(
            service.embedder.embed_documents(
                ["A man is eating food.", "Somebody has a meal.", "The moon orbits Earth."]
            )
        )
    except FileNotFoundError:
        pytest.skip("MiniLM checkpoint not cached on this host")
    assert a.shape == (384,) and np.isclose(a @ a, 1)
    assert a @ b > a @ c + 0.25
    HybridKBIndex.build_and_save(
        index_dir=tmp_path, embedder=service.embedder, embedding_cache=service.cache
    )
    result = service.search("failed password followed by a successful login")
    assert result.mode == "hybrid_reranked" and not result.fallback_reason
    assert any(item.vector_score > 0 for item in result.results)
    assert service.search(result.query).embedding_cache_hit
