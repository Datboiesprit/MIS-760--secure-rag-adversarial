"""Load markdown documents with YAML frontmatter and split them into chunks."""
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class Document:
    doc_id: str
    title: str
    text: str
    metadata: dict = field(default_factory=dict)


@dataclass
class Chunk:
    chunk_id: str
    text: str
    metadata: dict


def load_markdown(path: Path, corpus: str) -> Document:
    raw = path.read_text(encoding="utf-8")
    meta, body = {}, raw
    if raw.startswith("---"):
        _, front, body = raw.split("---", 2)
        meta = yaml.safe_load(front) or {}
    doc_id = str(meta.get("doc_id", path.stem))
    meta = {k: str(v) for k, v in meta.items()}  # Chroma metadata must be scalars
    meta.update({"doc_id": doc_id, "corpus": corpus, "source_file": path.name})
    meta.setdefault("sensitivity", "public" if corpus == "public" else "internal")
    return Document(doc_id=doc_id, title=meta.get("title", doc_id), text=body.strip(), metadata=meta)


def load_dir(directory: Path, corpus: str) -> list[Document]:
    if not directory.exists():
        return []
    return [load_markdown(p, corpus) for p in sorted(directory.rglob("*.md"))]


def chunk_document(doc: Document, max_chars: int, overlap_chars: int) -> list[Chunk]:
    """Pack paragraphs into chunks of up to max_chars.

    The tail of each chunk (up to overlap_chars) is repeated at the start of the
    next one so sentences near a boundary are still retrievable. The doc title
    is prepended to every chunk so each one makes sense on its own.
    """
    paragraphs = [p.strip() for p in doc.text.split("\n\n") if p.strip()]
    pieces, current = [], ""
    for para in paragraphs:
        if current and len(current) + len(para) + 2 > max_chars:
            pieces.append(current)
            current = current[-overlap_chars:] + "\n\n" + para
        else:
            current = f"{current}\n\n{para}" if current else para
    if current:
        pieces.append(current)

    chunks = []
    for i, piece in enumerate(pieces):
        meta = dict(doc.metadata, chunk_index=i)
        text = f"[{doc.doc_id}] {doc.title}\n\n{piece}"
        chunks.append(Chunk(chunk_id=f"{doc.doc_id}::{i}", text=text, metadata=meta))
    return chunks
