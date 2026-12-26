"""CPU-only inference for the pinned all-MiniLM-L6-v2 BERT checkpoint."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path

import numpy as np

MODEL = "local:all-MiniLM-L6-v2"
REV = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
WEIGHTS = "53aa51172d142c89d9012cce15ae4d6cc0ca6895895114379cacb4fab128d9db"


def _norm(x, weights, name):
    delta = x - x.mean(-1, keepdims=True)
    z = delta / np.sqrt((delta * delta).mean(-1, keepdims=True) + 1e-12)
    return z * weights[name + ".weight"] + weights[name + ".bias"]


@lru_cache(maxsize=1)
def _load():
    root = (
        Path.home()
        / ".cache/huggingface/hub"
        / "models--sentence-transformers--all-MiniLM-L6-v2/snapshots"
        / REV
    )
    vocab = {w: i for i, w in enumerate((root / "vocab.txt").read_text("utf-8").splitlines())}
    file = root / "model.safetensors"
    with file.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != WEIGHTS:
            raise ValueError("Unexpected MiniLM checkpoint")
        f.seek(0)
        size = int.from_bytes(f.read(8), "little")
        header = json.loads(f.read(size))
    weights = {
        name: np.memmap(
            file,
            mode="r",
            dtype="<f4",
            shape=tuple(t["shape"]),
            offset=8 + size + t["data_offsets"][0],
        )
        for name, t in header.items()
        if t.get("dtype") == "F32"
    }
    return vocab, weights


def _ids(text, vocab):
    # Uncased WordPiece with [CLS], [SEP] and a 256-token sentence limit.
    text = "".join(
        c for c in unicodedata.normalize("NFD", text.lower()) if unicodedata.category(c) != "Mn"
    )
    ids = [vocab["[CLS]"]]
    for word in re.findall(r"[^\W_]+|[^\w\s]|_", text):
        pieces = []
        start = 0
        while start < len(word):
            for end in range(min(len(word), 100), start, -1):
                part = ("##" if start else "") + word[start:end]
                if part in vocab and len(word) <= 100:
                    pieces.append(vocab[part])
                    start = end
                    break
            else:
                pieces = [vocab["[UNK]"]]
                break
        ids.extend(pieces)
        if len(ids) >= 255:
            break
    return ids[:255] + [vocab["[SEP]"]]


class MiniLM:
    model_id = MODEL + "@" + REV + ":numpy-v1"
    dim = 384
    is_fake = False

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self.embed_query(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        vocab, w = _load()
        ids = _ids(text, vocab)
        n = len(ids)
        x = (
            w["embeddings.word_embeddings.weight"][ids]
            + w["embeddings.position_embeddings.weight"][:n]
            + w["embeddings.token_type_embeddings.weight"][0]
        )
        x = _norm(x, w, "embeddings.LayerNorm")

        def linear(t, name):
            return t @ w[name + ".weight"].T + w[name + ".bias"]

        for layer in range(6):
            prefix = f"encoder.layer.{layer}."
            q, k, v = (
                linear(x, prefix + "attention.self." + part).reshape(n, 12, 32).transpose(1, 0, 2)
                for part in ("query", "key", "value")
            )
            scores = (q @ k.transpose(0, 2, 1)) * (32**-0.5)
            probs = np.exp(scores - scores.max(-1, keepdims=True))
            attended = ((probs / probs.sum(-1, keepdims=True)) @ v).transpose(1, 0, 2)
            x = _norm(
                x + linear(attended.reshape(n, 384), prefix + "attention.output.dense"),
                w,
                prefix + "attention.output.LayerNorm",
            )
            h = linear(x, prefix + "intermediate.dense")
            # Tanh approximation to GELU.
            h = 0.5 * h * (1 + np.tanh(0.79788456 * (h + 0.044715 * h * h * h)))
            x = _norm(x + linear(h, prefix + "output.dense"), w, prefix + "output.LayerNorm")
        pooled = x.mean(0)
        norm = np.linalg.norm(pooled)
        if not np.isfinite(norm) or norm < 1e-10:
            raise ValueError("Invalid MiniLM vector")
        return (pooled / norm).tolist()
