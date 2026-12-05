"""Embedding model + Chroma collection, shared by ingest and query."""
from functools import lru_cache

import chromadb

import config


@lru_cache(maxsize=1)
def get_embedder():
    from sentence_transformers import SentenceTransformer  # imported lazily: heavy

    return SentenceTransformer(config.EMBED_MODEL)


def _hash_embed(texts: list[str], dim: int = 1024) -> list[list[float]]:
    """Offline keyword-hashing embedder for testing only (RAG_EMBED_MODEL=hash).
    Not semantic: never use it for real experiments."""
    import hashlib
    import re

    import numpy as np

    out = []
    for t in texts:
        v = np.zeros(dim)
        for tok in re.findall(r"[a-z0-9]{3,}", t.lower()):
            v[int(hashlib.md5(tok.encode()).hexdigest(), 16) % dim] += 1
        n = np.linalg.norm(v)
        out.append((v / n if n else v).tolist())
    return out


def embed(texts: list[str]) -> list[list[float]]:
    if config.EMBED_MODEL == "hash":
        return _hash_embed(texts)
    vectors = get_embedder().encode(texts, normalize_embeddings=True, show_progress_bar=len(texts) > 64)
    return vectors.tolist()


def get_collection(reset: bool = False):
    client = chromadb.PersistentClient(path=str(config.CHROMA_DIR))
    if reset:
        try:
            client.delete_collection(config.COLLECTION)
        except Exception:
            pass
    return client.get_or_create_collection(config.COLLECTION, metadata={"hnsw:space": "cosine"})
