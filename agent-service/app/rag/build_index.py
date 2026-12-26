from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.config import get_settings
from app.rag.chunker import DEFAULT_KB_DIR, export_kb_manifest, load_and_scan_kb
from app.rag.embeddings import DEFAULT_EMBEDDING_CACHE_DIR, DiskEmbeddingCache, create_embedder
from app.rag.store import DEFAULT_INDEX_DIR, HybridKBIndex

DEFAULT_MANIFEST_OUT = Path(__file__).resolve().parents[3] / "contracts" / "knowledge_corpus.json"


def build_kb_index(
    *,
    kb_dir: Path = DEFAULT_KB_DIR,
    index_dir: Path = DEFAULT_INDEX_DIR,
    manifest_out: Path | None = DEFAULT_MANIFEST_OUT,
    force_fake: bool = False,
) -> tuple[HybridKBIndex, int, int]:
    settings = get_settings()
    metas, chunks = load_and_scan_kb(kb_dir, fail_on_injection=True)
    embedder = create_embedder(settings, force_fake=force_fake)
    cache = DiskEmbeddingCache(DEFAULT_EMBEDDING_CACHE_DIR)
    idx = HybridKBIndex.build_and_save(
        kb_dir=kb_dir,
        index_dir=index_dir,
        embedder=embedder,
        embedding_cache=cache,
        fail_on_injection=True,
    )
    if manifest_out is not None:
        export_kb_manifest(metas, chunks, manifest_out)
    return idx, len(metas), len(chunks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build TriageIQ RAG KB index (BM25 + vector).")
    parser.add_argument("--kb-dir", default=str(DEFAULT_KB_DIR))
    parser.add_argument("--index-dir", default=str(DEFAULT_INDEX_DIR))
    parser.add_argument("--manifest-out", default=str(DEFAULT_MANIFEST_OUT))
    parser.add_argument(
        "--fake-embeddings",
        action="store_true",
        help="Use offline deterministic hash embeddings even if GEMINI_API_KEY is present.",
    )
    args = parser.parse_args(argv)

    idx, n_docs, n_chunks = build_kb_index(
        kb_dir=Path(args.kb_dir),
        index_dir=Path(args.index_dir),
        manifest_out=Path(args.manifest_out) if args.manifest_out else None,
        force_fake=args.fake_embeddings,
    )
    print(
        f"[rag.build_index] Indexed {n_docs} KB docs -> {n_chunks} chunks "
        f"(model={idx.embedding_model}, dim={idx.embedding_dim}) into {args.index_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
