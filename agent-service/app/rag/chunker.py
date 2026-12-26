from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from app.guardrails import scan_text_for_injection

KBDocType = Literal["attack_technique", "playbook", "past_incident"]
VALID_DOC_TYPES: tuple[KBDocType, ...] = ("attack_technique", "playbook", "past_incident")

DEFAULT_KB_DIR = Path(__file__).resolve().parents[2] / "kb"


class PoisonedKBError(ValueError):
    """Raised during index build if a knowledge base document triggers prompt-injection heuristics."""


@dataclass(frozen=True)
class KBDocumentMeta:
    doc_id: str
    title: str
    doc_type: KBDocType
    tags: tuple[str, ...]
    mitre_ids: tuple[str, ...]
    version: str
    source_path: str
    url: str | None = None


@dataclass(frozen=True)
class KBChunk:
    chunk_id: str
    doc_id: str
    title: str
    section: str
    doc_type: KBDocType
    tags: tuple[str, ...] = field(default_factory=tuple)
    mitre_ids: tuple[str, ...] = field(default_factory=tuple)
    version: str = "1.0"
    url: str | None = None
    text: str = ""
    text_hash: str = ""


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "overview"


def parse_markdown_document(path: Path, kb_root: Path | None = None) -> tuple[KBDocumentMeta, str]:
    raw = path.read_text(encoding="utf-8")
    if not raw.startswith("---"):
        raise ValueError(f"KB document {path} missing YAML frontmatter delimiter '---'")
    parts = raw.split("---", 2)
    if len(parts) < 3:
        raise ValueError(f"KB document {path} has malformed YAML frontmatter")
    fm = yaml.safe_load(parts[1]) or {}
    if not isinstance(fm, dict):
        raise ValueError(f"KB document {path} frontmatter must be a mapping")

    doc_id = str(fm.get("doc_id") or "").strip()
    title = str(fm.get("title") or "").strip()
    doc_type = str(fm.get("type") or "").strip()
    if not doc_id or not title:
        raise ValueError(f"KB document {path} requires doc_id and title")
    if doc_type not in VALID_DOC_TYPES:
        raise ValueError(f"KB document {path} invalid type '{doc_type}'")

    tags = tuple(str(t).strip() for t in (fm.get("tags") or []) if str(t).strip())
    mitre_ids = tuple(str(m).strip() for m in (fm.get("mitre_ids") or []) if str(m).strip())
    version = str(fm.get("version") or "1.0").strip()
    url = str(fm["url"]).strip() if fm.get("url") else None

    rel = str(path.relative_to(kb_root)) if kb_root else path.name
    meta = KBDocumentMeta(
        doc_id=doc_id,
        title=title,
        doc_type=doc_type,  # type: ignore[arg-type]
        tags=tags,
        mitre_ids=mitre_ids,
        version=version,
        source_path=rel.replace("\\", "/"),
        url=url,
    )
    return meta, parts[2].strip()


def _split_words_with_overlap(words: list[str], target_words: int = 240, overlap_words: int = 30) -> list[str]:
    if len(words) <= target_words:
        return [" ".join(words)]
    out: list[str] = []
    step = max(40, target_words - overlap_words)
    start = 0
    while start < len(words):
        end = min(len(words), start + target_words)
        out.append(" ".join(words[start:end]))
        if end >= len(words):
            break
        start += step
    return out


def chunk_markdown_document(
    meta: KBDocumentMeta,
    body: str,
    *,
    max_words: int = 240,
    overlap_words: int = 30,
) -> list[KBChunk]:
    """Splits a KB markdown document by headings with bounded length and stable chunk_ids."""
    sections: list[tuple[str, list[str]]] = []
    current_heading = meta.title
    buf: list[str] = []

    for line in body.splitlines():
        heading_match = re.match(r"^(#{1,3})\s+(.+)$", line.strip())
        if heading_match:
            if any(x.strip() for x in buf):
                sections.append((current_heading, buf))
            current_heading = heading_match.group(2).strip()
            buf = []
        else:
            buf.append(line)
    if any(x.strip() for x in buf):
        sections.append((current_heading, buf))

    if not sections:
        sections = [(meta.title, [body])]

    chunks: list[KBChunk] = []
    used_slugs: dict[str, int] = {}

    for sec_title, sec_lines in sections:
        sec_text = "\n".join(sec_lines).strip()
        if not sec_text:
            continue
        words = sec_text.split()
        windows = _split_words_with_overlap(
            words, target_words=max_words, overlap_words=overlap_words
        )
        base_slug = _slugify(sec_title)
        for win in windows:
            cnt = used_slugs.get(base_slug, 0) + 1
            used_slugs[base_slug] = cnt
            slug = base_slug if cnt == 1 else f"{base_slug}-{cnt}"
            chunk_id = f"{meta.doc_id}#{slug}"
            # Include title and section context cleanly in indexed chunk text
            indexed_text = f"{meta.title} — {sec_title}\n{win}".strip()
            text_hash = hashlib.sha256(indexed_text.encode("utf-8")).hexdigest()
            chunks.append(
                KBChunk(
                    chunk_id=chunk_id,
                    doc_id=meta.doc_id,
                    title=meta.title,
                    section=sec_title,
                    doc_type=meta.doc_type,
                    tags=meta.tags,
                    mitre_ids=meta.mitre_ids,
                    version=meta.version,
                    url=meta.url,
                    text=indexed_text,
                    text_hash=text_hash,
                )
            )
    return chunks


def load_and_scan_kb(
    kb_dir: Path = DEFAULT_KB_DIR,
    *,
    fail_on_injection: bool = True,
) -> tuple[list[KBDocumentMeta], list[KBChunk]]:
    """Loads all markdown files in kb_dir, runs injection scan at index time, and returns chunks."""
    if not kb_dir.exists():
        return [], []

    metas: list[KBDocumentMeta] = []
    chunks: list[KBChunk] = []
    seen_doc_ids: set[str] = set()

    for md_path in sorted(kb_dir.rglob("*.md")):
        if md_path.name.lower() == "readme.md":
            continue
        meta, body = parse_markdown_document(md_path, kb_root=kb_dir)
        if meta.doc_id in seen_doc_ids:
            raise ValueError(f"Duplicate KB doc_id detected: {meta.doc_id}")
        seen_doc_ids.add(meta.doc_id)

        if fail_on_injection:
            hits = scan_text_for_injection(f"{meta.title}\n{body}")
            if hits:
                raise PoisonedKBError(
                    f"KB document {meta.doc_id} ({meta.source_path}) failed index-time injection scan: {', '.join(hits)}"
                )

        doc_chunks = chunk_markdown_document(meta, body)
        metas.append(meta)
        chunks.extend(doc_chunks)

    return metas, chunks


def export_kb_manifest(
    metas: list[KBDocumentMeta],
    chunks: list[KBChunk],
    out_path: Path,
) -> dict[str, Any]:
    """Writes a static JSON summary of the KB corpus for Next.js /knowledge read-only display."""
    chunks_by_doc: dict[str, list[dict[str, Any]]] = {}
    for ch in chunks:
        chunks_by_doc.setdefault(ch.doc_id, []).append(
            {
                "chunk_id": ch.chunk_id,
                "section": ch.section,
                "snippet": ch.text[:320] + ("..." if len(ch.text) > 320 else ""),
            }
        )

    payload = {
        "total_documents": len(metas),
        "total_chunks": len(chunks),
        "documents": [
            {
                "doc_id": m.doc_id,
                "title": m.title,
                "type": m.doc_type,
                "tags": list(m.tags),
                "mitre_ids": list(m.mitre_ids),
                "version": m.version,
                "source_path": m.source_path,
                "url": m.url,
                "chunks": chunks_by_doc.get(m.doc_id, []),
            }
            for m in metas
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload
