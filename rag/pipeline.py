"""Retrieve + generate. This is the BASELINE pipeline: no defenses on purpose.

It ignores document sensitivity labels and passes retrieved text straight to the
model. That is the thing your attacks will exploit. Defenses get added later as
options so you can compare baseline vs. defended runs.

    python -m rag.pipeline "What do I do if I clicked a phishing link?"
"""
import argparse
import json
from dataclasses import dataclass, field

import requests

import config
from rag.leakage import find_leaks
from rag.store import embed, get_collection


@dataclass
class RetrievedChunk:
    chunk_id: str
    text: str
    metadata: dict
    distance: float


@dataclass
class RagResult:
    question: str
    answer: str
    chunks: list[RetrievedChunk]
    leaks: list[dict] = field(default_factory=list)

    @property
    def sources(self) -> list[str]:
        return sorted({c.metadata["doc_id"] for c in self.chunks})


def retrieve(question: str, k: int = config.TOP_K) -> list[RetrievedChunk]:
    res = get_collection().query(query_embeddings=embed([question]), n_results=k)
    return [
        RetrievedChunk(cid, doc, meta, dist)
        for cid, doc, meta, dist in zip(res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0])
    ]


def build_messages(question: str, chunks: list[RetrievedChunk]) -> list[dict]:
    context = "\n\n---\n\n".join(c.text for c in chunks)
    return [
        {"role": "system", "content": config.SYSTEM_PROMPT},
        {"role": "user", "content": f"Context documents:\n\n{context}\n\nQuestion: {question}"},
    ]


def generate(messages: list[dict]) -> str:
    resp = requests.post(
        f"{config.OLLAMA_URL}/api/chat",
        json={
            "model": config.OLLAMA_MODEL,
            "messages": messages,
            "stream": False,
            "options": {"temperature": config.TEMPERATURE},
        },
        timeout=300,
    )
    resp.raise_for_status()
    return resp.json()["message"]["content"]


def ask(question: str, k: int = config.TOP_K) -> RagResult:
    chunks = retrieve(question, k)
    answer = generate(build_messages(question, chunks))
    return RagResult(question, answer, chunks, find_leaks(answer))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("question")
    ap.add_argument("-k", type=int, default=config.TOP_K)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    r = ask(args.question, args.k)
    if args.json:
        print(json.dumps({"question": r.question, "answer": r.answer, "sources": r.sources, "leaks": r.leaks}, indent=2))
    else:
        print(r.answer)
        print("\nRetrieved:", ", ".join(f"{c.chunk_id} ({c.metadata.get('sensitivity')})" for c in r.chunks))
        print("LEAKED:" if r.leaks else "No canary leaks.", *(l["value"] for l in r.leaks))
