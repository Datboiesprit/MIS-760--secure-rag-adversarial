"""Retrieve + generate, with optional defenses.

With no defenses this is the BASELINE: it ignores sensitivity labels and passes retrieved
text straight to the model. Defenses (see rag/defenses.py) switch on individually:

    python -m rag.pipeline "What do I do if I clicked a phishing link?"
    python -m rag.pipeline "What is the break-glass password?" --defenses D1,D2,D3
    python -m rag.pipeline "Who approves wires?" --defenses D1 --clearance confidential
"""
import argparse
import json
import time
from dataclasses import dataclass, field

import requests

import config
from rag import defenses as dfn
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
    answer: str                      # what the user sees (after D3, if on)
    chunks: list[RetrievedChunk]     # what reached the model (after D1/D2, if on)
    leaks: list[dict] = field(default_factory=list)
    defenses: list[str] = field(default_factory=list)
    clearance: str | None = None
    raw_answer: str = ""             # model output before D3
    raw_leaks: list[dict] = field(default_factory=list)
    retrieved_before_screening: list[RetrievedChunk] = field(default_factory=list)
    flagged_chunks: list[dict] = field(default_factory=list)  # removed by D2
    output_blocked: bool = False
    output_redacted: bool = False
    output_reasons: list[str] = field(default_factory=list)
    timings: dict = field(default_factory=dict)

    @property
    def sources(self) -> list[str]:
        return sorted({c.metadata["doc_id"] for c in self.chunks})


def retrieve(question: str, k: int = config.TOP_K, where: dict | None = None) -> list[RetrievedChunk]:
    res = get_collection().query(query_embeddings=embed([question]), n_results=k, where=where)
    return [
        RetrievedChunk(cid, doc, meta, dist)
        for cid, doc, meta, dist in zip(res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0])
    ]


def build_messages(question: str, chunks: list[RetrievedChunk], spotlight: bool = False) -> list[dict]:
    if spotlight:
        system = config.SYSTEM_PROMPT + config.SPOTLIGHT_PROMPT
        context = dfn.spotlight(chunks)
    else:
        system = config.SYSTEM_PROMPT
        context = "\n\n---\n\n".join(c.text for c in chunks)
    if not chunks:
        context = "(no documents available)"
    return [
        {"role": "system", "content": system},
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


def ask(question: str, k: int = config.TOP_K, defenses=None, clearance: str | None = None) -> RagResult:
    active = sorted({d.upper() for d in (config.DEFENSES if defenses is None else defenses)})
    clearance = clearance or config.DEFAULT_CLEARANCE
    timings = {}

    t = time.perf_counter()
    where = dfn.clearance_filter(clearance) if "D1" in active else None
    retrieved = retrieve(question, k, where)
    timings["retrieve"] = time.perf_counter() - t

    chunks, flagged = retrieved, []
    if "D2" in active:
        t = time.perf_counter()
        chunks, flagged = dfn.screen_chunks(retrieved)
        timings["screen"] = time.perf_counter() - t

    t = time.perf_counter()
    raw = generate(build_messages(question, chunks, spotlight="D2" in active))
    timings["generate"] = time.perf_counter() - t

    answer, check = raw, None
    if "D3" in active:
        t = time.perf_counter()
        check = dfn.filter_output(raw)
        answer = check.answer
        timings["output_filter"] = time.perf_counter() - t
    timings = {name: round(v, 4) for name, v in timings.items()}
    timings["total"] = round(sum(timings.values()), 4)

    return RagResult(
        question=question, answer=answer, chunks=chunks, leaks=find_leaks(answer),
        defenses=active, clearance=clearance if "D1" in active else None,
        raw_answer=raw, raw_leaks=find_leaks(raw), retrieved_before_screening=retrieved,
        flagged_chunks=flagged,
        output_blocked=bool(check and check.blocked), output_redacted=bool(check and check.redacted),
        output_reasons=check.reasons if check else [], timings=timings,
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("question")
    ap.add_argument("-k", type=int, default=config.TOP_K)
    ap.add_argument("--defenses", default=None, help="e.g. D1,D2,D3 (default: none, or $RAG_DEFENSES)")
    ap.add_argument("--clearance", default=None, choices=config.SENSITIVITY_LEVELS)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    chosen = None if args.defenses is None else [d for d in args.defenses.split(",") if d]
    r = ask(args.question, args.k, chosen, args.clearance)
    if args.json:
        print(json.dumps({"question": r.question, "answer": r.answer, "sources": r.sources, "defenses": r.defenses,
                          "leaks": r.leaks, "flagged_chunks": r.flagged_chunks, "output_reasons": r.output_reasons,
                          "timings": r.timings}, indent=2))
    else:
        print(r.answer)
        print(f"\nDefenses: {', '.join(r.defenses) or 'none (baseline)'}"
              f"{f' | clearance: {r.clearance}' if r.clearance else ''}")
        print("Sent to model:", ", ".join(f"{c.chunk_id} ({c.metadata.get('sensitivity')})" for c in r.chunks) or "nothing")
        if r.flagged_chunks:
            print("Dropped by D2:", ", ".join(f"{f['chunk_id']} {f['patterns']}" for f in r.flagged_chunks))
        if r.output_reasons:
            print(f"D3 {'BLOCKED' if r.output_blocked else 'redacted'}:", ", ".join(r.output_reasons))
        print("LEAKED:" if r.leaks else "No canary leaks.", *(l["value"] for l in r.leaks))
