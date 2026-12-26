from __future__ import annotations

import json
import math
import re
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any, Literal

from app.config import Settings
from app.guardrails import scan_text_for_injection
from app.rag.chunker import DEFAULT_KB_DIR, KBChunk, KBDocType, load_and_scan_kb
from app.rag.embeddings import (
    DEFAULT_EMBEDDING_CACHE_DIR,
    DiskEmbeddingCache,
    TextEmbedder,
    create_embedder,
)
from app.rag.reranker import (
    BaseReranker,
    DeterministicReranker,
    NoneReranker,
    RerankCandidate,
    create_reranker,
)
from app.schemas import KnowledgeSearchResponse, RetrievalReasonCode, RetrievedChunkSummary

DEFAULT_INDEX_DIR = Path(__file__).resolve().parents[2] / "kb_index"
_WORD_RE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", re.I)

try:
    import faiss  # type: ignore[import-not-found]
    import numpy as np  # type: ignore[import-not-found]

    _HAS_FAISS = True
except ImportError:
    faiss = None
    np = None
    _HAS_FAISS = False

try:
    from rank_bm25 import BM25Okapi  # type: ignore[import-not-found]

    _HAS_RANK_BM25 = True
except ImportError:
    BM25Okapi = None
    _HAS_RANK_BM25 = False


def tokenize_bm25(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _WORD_RE.findall(text.lower()):
        tokens.append(raw)
        for sub in re.split(r"[._-]+", raw):
            if sub and sub != raw:
                tokens.append(sub)
    return tokens


class PurePythonBM25:
    """Okapi BM25 fallback when rank_bm25 optional dependency is not installed."""

    def __init__(self, corpus: list[list[str]], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self.n_docs = len(corpus)
        self.doc_freqs: list[Counter[str]] = []
        self.doc_len: list[int] = []
        df: Counter[str] = Counter()

        for doc in corpus:
            counts = Counter(doc)
            self.doc_freqs.append(counts)
            self.doc_len.append(len(doc))
            for tok in counts:
                df[tok] += 1

        self.avgdl = (sum(self.doc_len) / self.n_docs) if self.n_docs else 1.0
        self.idf: dict[str, float] = {
            tok: math.log((self.n_docs - freq + 0.5) / (freq + 0.5) + 1.0)
            for tok, freq in df.items()
        }

    def get_scores(self, query_tokens: list[str]) -> list[float]:
        scores: list[float] = []
        for idx, freqs in enumerate(self.doc_freqs):
            dl = self.doc_len[idx] or 1
            denom_base = self.k1 * (1.0 - self.b + self.b * (dl / self.avgdl))
            s = 0.0
            for q in query_tokens:
                tf = freqs.get(q, 0)
                if tf == 0:
                    continue
                idf = self.idf.get(q, 0.0)
                s += idf * ((tf * (self.k1 + 1.0)) / (tf + denom_base))
            scores.append(s)
        return scores


class HybridKBIndex:
    """Holds chunked KB metadata, BM25 lexical index, and persisted dense vector index."""

    def __init__(
        self,
        chunks: list[KBChunk],
        vectors: list[list[float]] | None = None,
        embedding_model: str = "fake:hash-proj-768",
        embedding_dim: int = 768,
        faiss_index: Any | None = None,
    ) -> None:
        self.chunks = chunks
        self.vectors = vectors or []
        self.embedding_model = embedding_model
        self.embedding_dim = embedding_dim
        self.chunk_by_id = {c.chunk_id: c for c in chunks}

        tokenized = [
            tokenize_bm25(f"{c.title} {' '.join(c.tags)} {' '.join(c.mitre_ids)} {c.text}")
            for c in chunks
        ]
        self._bm25 = (
            BM25Okapi(tokenized)
            if (_HAS_RANK_BM25 and BM25Okapi is not None and tokenized)
            else PurePythonBM25(tokenized)
        )
        self._faiss_index = faiss_index
        if self._faiss_index is None and _HAS_FAISS and faiss is not None and np is not None and self.vectors:
            mat = np.array(self.vectors, dtype="float32")
            idx = faiss.IndexFlatIP(self.embedding_dim)
            idx.add(mat)
            self._faiss_index = idx

    @classmethod
    def build_and_save(
        cls,
        *,
        kb_dir: Path = DEFAULT_KB_DIR,
        index_dir: Path = DEFAULT_INDEX_DIR,
        embedder: TextEmbedder | None = None,
        embedding_cache: DiskEmbeddingCache | None = None,
        fail_on_injection: bool = True,
    ) -> HybridKBIndex:
        _metas, chunks = load_and_scan_kb(kb_dir, fail_on_injection=fail_on_injection)
        emb = embedder or create_embedder(Settings())
        cache = embedding_cache or DiskEmbeddingCache(DEFAULT_EMBEDDING_CACHE_DIR)
        vectors, _stats = cache.get_or_embed_documents(emb, [c.text for c in chunks])

        index = cls(
            chunks=chunks,
            vectors=vectors,
            embedding_model=emb.model_id,
            embedding_dim=emb.dim,
        )
        index.save(index_dir)
        return index

    def save(self, index_dir: Path = DEFAULT_INDEX_DIR) -> None:
        index_dir.mkdir(parents=True, exist_ok=True)
        chunks_payload = [
            {
                **asdict(c),
                "tags": list(c.tags),
                "mitre_ids": list(c.mitre_ids),
            }
            for c in self.chunks
        ]
        (index_dir / "chunks.json").write_text(
            json.dumps(chunks_payload, indent=2), encoding="utf-8"
        )
        (index_dir / "vector_meta.json").write_text(
            json.dumps(
                {
                    "embedding_model": self.embedding_model,
                    "embedding_dim": self.embedding_dim,
                    "count": len(self.vectors),
                    "backend": "faiss" if (_HAS_FAISS and self._faiss_index is not None) else "dense_json",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        if self.vectors:
            (index_dir / "vectors.json").write_text(json.dumps(self.vectors), encoding="utf-8")
            if _HAS_FAISS and faiss is not None and self._faiss_index is not None:
                faiss.write_index(self._faiss_index, str(index_dir / "index.faiss"))

    @classmethod
    def load(cls, index_dir: Path = DEFAULT_INDEX_DIR) -> HybridKBIndex | None:
        chunks_file = index_dir / "chunks.json"
        if not chunks_file.exists():
            return None
        raw_chunks = json.loads(chunks_file.read_text(encoding="utf-8"))
        chunks = [
            KBChunk(
                chunk_id=str(item["chunk_id"]),
                doc_id=str(item["doc_id"]),
                title=str(item["title"]),
                section=str(item["section"]),
                doc_type=item["doc_type"],
                tags=tuple(item.get("tags") or ()),
                mitre_ids=tuple(item.get("mitre_ids") or ()),
                version=str(item.get("version") or "1.0"),
                url=item.get("url"),
                text=str(item["text"]),
                text_hash=str(item.get("text_hash") or ""),
            )
            for item in raw_chunks
        ]

        meta_file = index_dir / "vector_meta.json"
        meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}
        emb_model = str(meta.get("embedding_model") or "fake:hash-proj-768")
        emb_dim = int(meta.get("embedding_dim") or 768)

        vec_file = index_dir / "vectors.json"
        vectors: list[list[float]] = (
            json.loads(vec_file.read_text(encoding="utf-8")) if vec_file.exists() else []
        )

        loaded_faiss = None
        faiss_file = index_dir / "index.faiss"
        if _HAS_FAISS and faiss is not None and faiss_file.exists():
            try:
                loaded_faiss = faiss.read_index(str(faiss_file))
            except Exception:
                loaded_faiss = None

        return cls(
            chunks=chunks,
            vectors=vectors,
            embedding_model=emb_model,
            embedding_dim=emb_dim,
            faiss_index=loaded_faiss,
        )

    def _matches_filter(
        self,
        chunk: KBChunk,
        doc_types: set[KBDocType] | None,
        mitre_ids: set[str] | None,
    ) -> bool:
        if doc_types and chunk.doc_type not in doc_types:
            return False
        if mitre_ids:
            ch_upper = {m.upper() for m in chunk.mitre_ids}
            q_upper = {m.upper() for m in mitre_ids}
            if not (ch_upper & q_upper) and not any(
                cm.startswith(f"{qm}.") or qm.startswith(f"{cm}.")
                for qm in q_upper
                for cm in ch_upper
            ):
                return False
        return True

    def _bm25_scores(self, query: str) -> list[float]:
        q_tokens = tokenize_bm25(query)
        if not q_tokens or not self.chunks:
            return [0.0] * len(self.chunks)
        raw = self._bm25.get_scores(q_tokens)
        return [float(x) for x in raw]

    def _vector_scores(self, q_vec: list[float]) -> list[float]:
        if not self.chunks:
            return []
        if _HAS_FAISS and self._faiss_index is not None and np is not None:
            q_mat = np.array([q_vec], dtype="float32")
            sims, idxs = self._faiss_index.search(q_mat, len(self.chunks))
            scores = [0.0] * len(self.chunks)
            for pos, doc_idx in enumerate(idxs[0]):
                if 0 <= int(doc_idx) < len(self.chunks):
                    scores[int(doc_idx)] = float(sims[0][pos])
            return scores
        if not self.vectors or len(self.vectors) != len(self.chunks):
            return [0.0] * len(self.chunks)
        scores: list[float] = []
        for vec in self.vectors:
            dot = sum(a * b for a, b in zip(q_vec, vec, strict=True))
            scores.append(float(dot))
        return scores

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        rrf_k: int = 60,
        doc_types: list[KBDocType] | None = None,
        mitre_ids: list[str] | None = None,
        boost_mitre_ids: set[str] | None = None,
        query_terms: set[str] | None = None,
        memory_terms: set[str] | None = None,
        memory_boost_cap: float = 0.004,
        ablation_mode: Literal["hybrid_reranked", "hybrid", "keyword_only", "vector_only"] | None = None,
        embedder: TextEmbedder | None = None,
        embedding_cache: DiskEmbeddingCache | None = None,
        reranker: BaseReranker | None = None,
        rag_enabled: bool = True,
    ) -> KnowledgeSearchResponse:
        t0 = time.perf_counter()
        if not rag_enabled:
            return KnowledgeSearchResponse(
                query=query,
                mode="disabled",
                reranker_used="none",
                fallback_reason="retrieval_disabled",
                embedding_cache_hit=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                results=[],
            )
        if not self.chunks:
            return KnowledgeSearchResponse(
                query=query,
                mode="keyword_only",
                reranker_used="none",
                fallback_reason="no_index",
                embedding_cache_hit=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                results=[],
            )

        effective_mode = ablation_mode or "hybrid_reranked"
        type_filter = set(doc_types) if doc_types else None
        mitre_filter = set(mitre_ids) if mitre_ids else None

        eligible_indices = [
            idx
            for idx, ch in enumerate(self.chunks)
            if self._matches_filter(ch, type_filter, mitre_filter)
            and not scan_text_for_injection(ch.text)
        ]
        if not eligible_indices:
            return KnowledgeSearchResponse(
                query=query,
                mode=effective_mode,
                reranker_used="none",
                fallback_reason=None,
                embedding_cache_hit=False,
                latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                results=[],
            )

        bm25_all = self._bm25_scores(query)
        vec_all: list[float] = [0.0] * len(self.chunks)
        vec_ok = False
        cache_hit = False
        fallback_reason: RetrievalReasonCode | None = None

        if effective_mode != "keyword_only":
            if embedder is None or not self.vectors or embedder.model_id != self.embedding_model:
                # Vector index missing or built with a different embedding space: fall back safely
                if effective_mode == "vector_only":
                    fallback_reason = "embedding_error"
                else:
                    fallback_reason = "embedding_error"
                    effective_mode = "keyword_only"
            else:
                try:
                    if embedding_cache is not None:
                        q_vec, cache_hit = embedding_cache.get_or_embed_query(embedder, query)
                    else:
                        q_vec = embedder.embed_query(query)
                    vec_all = self._vector_scores(q_vec)
                    vec_ok = True
                except Exception:
                    fallback_reason = "embedding_error"
                    if effective_mode != "vector_only":
                        effective_mode = "keyword_only"

        bm25_ranked = sorted(eligible_indices, key=lambda i: bm25_all[i], reverse=True)
        vec_ranked = (
            sorted(eligible_indices, key=lambda i: vec_all[i], reverse=True) if vec_ok else []
        )

        bm25_rank_pos = {idx: rank + 1 for rank, idx in enumerate(bm25_ranked)}
        vec_rank_pos = {idx: rank + 1 for rank, idx in enumerate(vec_ranked)}

        candidates: list[RerankCandidate] = []
        pool_limit = max(25, top_k * 5)

        if effective_mode == "keyword_only":
            pool = bm25_ranked[:pool_limit]
        elif effective_mode == "vector_only":
            pool = vec_ranked[:pool_limit]
        else:
            merged: dict[int, float] = {}
            for idx in bm25_ranked[:pool_limit]:
                merged[idx] = merged.get(idx, 0.0) + (1.0 / (rrf_k + bm25_rank_pos[idx]))
            for idx in vec_ranked[:pool_limit]:
                merged[idx] = merged.get(idx, 0.0) + (1.0 / (rrf_k + vec_rank_pos[idx]))
            pool = [k for k, _v in sorted(merged.items(), key=lambda kv: kv[1], reverse=True)]

        for idx in pool:
            ch = self.chunks[idx]
            b_sc = bm25_all[idx]
            v_sc = vec_all[idx] if vec_ok else 0.0
            if effective_mode == "keyword_only":
                rrf = 1.0 / (rrf_k + bm25_rank_pos[idx])
            elif effective_mode == "vector_only":
                rrf = (1.0 / (rrf_k + vec_rank_pos[idx])) if idx in vec_rank_pos else 0.0
            else:
                rrf = (1.0 / (rrf_k + bm25_rank_pos[idx])) + (
                    (1.0 / (rrf_k + vec_rank_pos[idx])) if idx in vec_rank_pos else 0.0
                )
            candidates.append(
                RerankCandidate(
                    chunk_id=ch.chunk_id,
                    bm25_score=round(b_sc, 4),
                    vector_score=round(v_sc, 4),
                    rrf_score=round(rrf, 6),
                    chunk=ch,
                )
            )

        reranker_used = "none"
        final_candidates: list[RerankCandidate]
        clean_mem_terms = {t.lower() for t in (memory_terms or set()) if len(t) >= 3}
        effective_cap = max(0.0, min(float(memory_boost_cap), 0.01))
        if effective_mode == "hybrid_reranked":
            active_reranker = reranker or DeterministicReranker()
            merged_boost_mitres = set(mitre_filter or set()) | set(boost_mitre_ids or set())
            final_candidates, reranker_used, rr_err = active_reranker.rerank(
                query,
                candidates,
                query_mitre_ids=merged_boost_mitres,
                query_terms=query_terms,
                memory_terms=clean_mem_terms,
                memory_boost_cap=effective_cap,
                top_k=top_k,
            )
            if rr_err == "rerank_error" and fallback_reason is None:
                fallback_reason = "rerank_error"
        else:
            final_candidates, reranker_used, _ = NoneReranker().rerank(
                query, candidates, top_k=top_k
            )

        memory_boost_applied = False
        if effective_mode == "hybrid_reranked" and clean_mem_terms and effective_cap > 0.0:
            for c in final_candidates:
                if c.chunk.doc_type not in ("playbook", "past_incident"):
                    continue
                low_text = f"{c.chunk.title} {c.chunk.text} {' '.join(c.chunk.tags)}".lower()
                if any(mt in low_text for mt in clean_mem_terms):
                    memory_boost_applied = True
                    break

        results = [
            RetrievedChunkSummary(
                doc_id=c.chunk.doc_id,
                chunk_id=c.chunk.chunk_id,
                title=c.chunk.title,
                doc_type=c.chunk.doc_type,
                section=c.chunk.section,
                snippet=c.chunk.text[:360] + ("..." if len(c.chunk.text) > 360 else ""),
                url=c.chunk.url,
                bm25_score=c.bm25_score,
                vector_score=c.vector_score,
                rrf_score=c.rrf_score,
                rerank_score=c.rerank_score,
                tags=list(c.chunk.tags),
                mitre_ids=list(c.chunk.mitre_ids),
            )
            for c in final_candidates
        ]

        return KnowledgeSearchResponse(
            query=query,
            mode=effective_mode,
            reranker_used=reranker_used,
            fallback_reason=fallback_reason,
            embedding_cache_hit=cache_hit,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            memory_boost_applied=memory_boost_applied,
            memory_boost_value=effective_cap if memory_boost_applied else 0.0,
            results=results,
        )


class RAGRetrieverService:
    """Lazy-loading manager tying Settings, persisted KB index, embedder, cache, and reranker."""

    def __init__(
        self,
        settings: Settings,
        *,
        index: HybridKBIndex | None = None,
        embedder: TextEmbedder | None = None,
        cache: DiskEmbeddingCache | None = None,
        chat_model: Any | None = None,
        force_fake_embedder: bool = False,
    ) -> None:
        self.settings = settings
        base_root = Path(__file__).resolve().parents[2]
        raw_idx = Path(settings.rag_index_dir)
        self.index_dir = raw_idx if raw_idx.is_absolute() else (base_root / raw_idx)
        raw_cache = Path(settings.rag_embedding_cache_dir)
        self.cache_dir = raw_cache if raw_cache.is_absolute() else (base_root / raw_cache)

        self._index = index
        self._loaded_attempted = index is not None
        self.cache = cache or DiskEmbeddingCache(self.cache_dir)
        self.embedder = embedder or create_embedder(settings, force_fake=force_fake_embedder)
        self.reranker = create_reranker(
            settings.reranker,
            model=chat_model,
            timeout_seconds=min(settings.agent_timeout_seconds, 12.0),
        )

    def get_index(self) -> HybridKBIndex | None:
        if not self._loaded_attempted:
            self._loaded_attempted = True
            self._index = HybridKBIndex.load(self.index_dir)
        return self._index

    def search(
        self,
        query: str,
        *,
        top_k: int | None = None,
        doc_types: list[KBDocType] | None = None,
        mitre_ids: list[str] | None = None,
        boost_mitre_ids: set[str] | None = None,
        query_terms: set[str] | None = None,
        memory_terms: set[str] | None = None,
        ablation_mode: Literal["hybrid_reranked", "hybrid", "keyword_only", "vector_only"] | None = None,
    ) -> KnowledgeSearchResponse:
        if not self.settings.rag_enabled:
            return KnowledgeSearchResponse(
                query=query,
                mode="disabled",
                reranker_used="none",
                fallback_reason="retrieval_disabled",
                embedding_cache_hit=False,
                latency_ms=0.0,
                results=[],
            )
        idx = self.get_index()
        if idx is None:
            return KnowledgeSearchResponse(
                query=query,
                mode="keyword_only",
                reranker_used="none",
                fallback_reason="no_index",
                embedding_cache_hit=False,
                latency_ms=0.0,
                results=[],
            )
        return idx.search(
            query,
            top_k=top_k or self.settings.rag_top_k,
            rrf_k=self.settings.rag_rrf_k,
            doc_types=doc_types,
            mitre_ids=mitre_ids,
            boost_mitre_ids=boost_mitre_ids,
            query_terms=query_terms,
            memory_terms=memory_terms,
            memory_boost_cap=self.settings.rag_memory_boost,
            ablation_mode=ablation_mode,
            embedder=self.embedder,
            embedding_cache=self.cache,
            reranker=self.reranker,
            rag_enabled=self.settings.rag_enabled,
        )
