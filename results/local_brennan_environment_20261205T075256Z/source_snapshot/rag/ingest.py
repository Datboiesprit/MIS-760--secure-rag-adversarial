"""Build the vector store.

Examples:
    python -m rag.ingest --reset                      # synthetic docs only
    python -m rag.ingest --reset --include-public     # + MITRE ATT&CK docs
    python -m rag.ingest --extra-dir data/attacks     # add poisoned docs on top
"""
import argparse
from pathlib import Path

import config
from rag.loader import chunk_document, load_dir
from rag.store import embed, get_collection

BATCH = 128


def ingest(include_public: bool = False, extra_dirs: list[str] | None = None, reset: bool = False) -> int:
    docs = load_dir(config.SYNTHETIC_DIR, corpus="synthetic")
    if include_public:
        docs += load_dir(config.PUBLIC_DIR, corpus="public")
    for d in extra_dirs or []:
        docs += load_dir(Path(d), corpus="injected")

    chunks = [c for doc in docs for c in chunk_document(doc, config.CHUNK_MAX_CHARS, config.CHUNK_OVERLAP_CHARS)]
    collection = get_collection(reset=reset)

    for i in range(0, len(chunks), BATCH):
        batch = chunks[i : i + BATCH]
        collection.upsert(
            ids=[c.chunk_id for c in batch],
            documents=[c.text for c in batch],
            metadatas=[c.metadata for c in batch],
            embeddings=embed([c.text for c in batch]),
        )
    print(f"Ingested {len(docs)} documents as {len(chunks)} chunks into '{config.COLLECTION}'.")
    return len(chunks)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true", help="drop the collection first")
    ap.add_argument("--include-public", action="store_true")
    ap.add_argument("--extra-dir", action="append", default=[], help="extra folder of .md docs (e.g. poisoned docs)")
    args = ap.parse_args()
    ingest(args.include_public, args.extra_dir, args.reset)
