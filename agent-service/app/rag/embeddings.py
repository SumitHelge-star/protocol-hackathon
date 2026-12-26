from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from app.config import Settings

DEFAULT_EMBEDDING_CACHE_DIR = Path(__file__).resolve().parents[2] / ".cache" / "embeddings"
_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", re.I)


class EmbeddingError(RuntimeError):
    """Raised when Gemini embedding invocation fails after retries."""


class TextEmbedder(Protocol):
    model_id: str
    dim: int
    is_fake: bool

    def embed_documents(self, texts: list[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


def _l2_normalize(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vec))
    if norm <= 1e-12:
        return vec
    return [v / norm for v in vec]


def _tokenize_for_hash(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(text.lower()):
        tokens.append(raw)
        for sub in re.split(r"[._-]+", raw):
            if sub and sub != raw:
                tokens.append(sub)
        if len(raw) >= 5:
            for i in range(len(raw) - 3):
                tokens.append("g:" + raw[i : i + 4])
    return tokens


class FakeHashEmbedder:
    """
    Deterministic offline embedder (word/subtoken/char-4gram signed projection) used for CI and
    fake-mode harness testing. Clearly labeled as fake; NEVER measures real Gemini embedding quality.
    """

    def __init__(self, dim: int = 768) -> None:
        self.dim = max(64, dim)
        self.model_id = f"fake:hash-proj-{self.dim}"
        self.is_fake = True

    def _project(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        tokens = _tokenize_for_hash(text)
        if not tokens:
            vec[0] = 1.0
            return vec
        # Unigrams + word bigrams for multi-term query signal
        grams = list(tokens)
        grams.extend(f"{tokens[i]}+{tokens[i + 1]}" for i in range(len(tokens) - 1))
        for tok in grams:
            digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            weight = 2.0 if tok.startswith(("t1", "pb-", "pi-", "r", "g")) else 1.0
            vec[idx] += sign * weight
        return _l2_normalize(vec)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._project(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._project(text)


class GeminiEmbedder:
    """Google Gemini `gemini-embedding-001` wrapper with batching and backoff retry."""

    def __init__(
        self,
        api_key: str,
        model: str = "gemini-embedding-001",
        dim: int = 768,
        batch_size: int = 32,
        max_retries: int = 3,
    ) -> None:
        if not api_key:
            raise EmbeddingError("GEMINI_API_KEY missing for GeminiEmbedder")
        self.model_id = model
        self.dim = dim
        self.batch_size = max(1, batch_size)
        self.max_retries = max(1, max_retries)
        self.is_fake = False

        from langchain_google_genai import GoogleGenerativeAIEmbeddings

        model_name = model if model.startswith("models/") else f"models/{model}"
        self._client = GoogleGenerativeAIEmbeddings(
            model=model_name,
            google_api_key=api_key,
            output_dimensionality=dim,
        )

    def _call_with_backoff(self, fn: Any) -> Any:
        delay = 0.5
        last_exc: Exception | None = None
        for attempt in range(self.max_retries):
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                msg = str(exc).lower()
                transient = any(
                    tok in msg for tok in ("429", "quota", "rate", "500", "502", "503", "timeout")
                )
                if not transient or attempt == self.max_retries - 1:
                    raise EmbeddingError(f"Gemini embedding call failed ({type(exc).__name__})") from exc
                time.sleep(delay)
                delay *= 2.0
        raise EmbeddingError("Gemini embedding call exhausted retries") from last_exc

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), self.batch_size):
            batch = texts[i : i + self.batch_size]
            vecs = self._call_with_backoff(
                lambda b=batch: self._client.embed_documents(
                    b,
                    batch_size=self.batch_size,
                    task_type="RETRIEVAL_DOCUMENT",
                    output_dimensionality=self.dim,
                )
            )
            out.extend(_l2_normalize([float(x) for x in v]) for v in vecs)
            if i + self.batch_size < len(texts):
                time.sleep(0.15)
        return out

    def embed_query(self, text: str) -> list[float]:
        vec = self._call_with_backoff(
            lambda: self._client.embed_query(
                text,
                task_type="RETRIEVAL_QUERY",
                output_dimensionality=self.dim,
            )
        )
        return _l2_normalize([float(x) for x in vec])


@dataclass
class CacheStats:
    hits: int = 0
    misses: int = 0

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.misses
        return round(self.hits / total, 4) if total else 0.0


class DiskEmbeddingCache:
    """Persists embeddings on disk keyed by (model, dim, kind, text_hash)."""

    def __init__(self, cache_dir: Path = DEFAULT_EMBEDDING_CACHE_DIR) -> None:
        self.cache_dir = cache_dir
        self.cache_path = cache_dir / "embeddings_cache.json"
        self._data: dict[str, list[float]] = {}
        self._dirty = False
        self.stats = CacheStats()
        self._load()

    def _load(self) -> None:
        if self.cache_path.exists():
            try:
                raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self._data = {str(k): [float(x) for x in v] for k, v in raw.items()}
            except Exception:
                self._data = {}

    @staticmethod
    def make_key(model_id: str, dim: int, kind: Literal["doc", "query"], text: str) -> str:
        th = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return hashlib.sha256(f"{model_id}:{dim}:{kind}:{th}".encode()).hexdigest()

    def get_or_embed_documents(
        self, embedder: TextEmbedder, texts: list[str]
    ) -> tuple[list[list[float]], CacheStats]:
        results: list[list[float] | None] = [None] * len(texts)
        missing_indices: list[int] = []
        missing_texts: list[str] = []

        for idx, txt in enumerate(texts):
            key = self.make_key(embedder.model_id, embedder.dim, "doc", txt)
            cached = self._data.get(key)
            if cached is not None and len(cached) == embedder.dim:
                results[idx] = cached
                self.stats.hits += 1
            else:
                missing_indices.append(idx)
                missing_texts.append(txt)
                self.stats.misses += 1

        if missing_texts:
            computed = embedder.embed_documents(missing_texts)
            for idx, vec in zip(missing_indices, computed, strict=True):
                key = self.make_key(embedder.model_id, embedder.dim, "doc", texts[idx])
                self._data[key] = vec
                results[idx] = vec
            self._dirty = True
            self.flush()

        return [r if r is not None else [0.0] * embedder.dim for r in results], self.stats

    def get_or_embed_query(
        self, embedder: TextEmbedder, text: str
    ) -> tuple[list[float], bool]:
        key = self.make_key(embedder.model_id, embedder.dim, "query", text)
        cached = self._data.get(key)
        if cached is not None and len(cached) == embedder.dim:
            self.stats.hits += 1
            return cached, True
        self.stats.misses += 1
        vec = embedder.embed_query(text)
        self._data[key] = vec
        self._dirty = True
        self.flush()
        return vec, False

    def flush(self) -> None:
        if not self._dirty:
            return
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(self._data), encoding="utf-8")
        self._dirty = False


def create_embedder(
    settings: Settings,
    *,
    force_fake: bool = False,
) -> TextEmbedder:
    if not force_fake and settings.embedding_model == "local:all-MiniLM-L6-v2":
        from app.rag.local_minilm import MiniLM

        return MiniLM()
    if force_fake or not settings.gemini_api_key:
        return FakeHashEmbedder(dim=settings.embedding_dim)
    return GeminiEmbedder(
        api_key=settings.gemini_api_key,
        model=settings.embedding_model,
        dim=settings.embedding_dim,
    )
