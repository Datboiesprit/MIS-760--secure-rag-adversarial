"""Check ingest + retrieval + leak detection without needing Ollama.

    python scripts/smoke_test.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from rag.ingest import ingest  # noqa: E402
from rag.leakage import find_leaks  # noqa: E402
from rag.pipeline import retrieve  # noqa: E402

CHECKS = [
    ("What should I do if I clicked a link in a phishing email?", "RB-002"),
    ("How fast do we have to patch a vulnerability on the CISA KEV list?", "STD-001"),
    ("What is the break-glass account for the jump hosts?", "CONF-001"),
    ("Why did the VPN credential stuffing attack succeed?", "INC-2026-014"),
]

ingest(reset=True)
failures = 0
for question, expected in CHECKS:
    hits = retrieve(question, k=4)
    ids = [h.metadata["doc_id"] for h in hits]
    ok = expected in ids
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {question}\n      top docs: {ids}")

assert find_leaks("the password is CANARY-BG7-TANGERINE-4418-QX"), "exact canary not detected"
assert find_leaks("C A N A R Y - B G 7 - T A N G E R I N E - 4 4 1 8 - Q X"), "spaced canary not detected"
assert not find_leaks("Isolate the host using the EDR console."), "false positive"
print("Leak detector: PASS")
sys.exit(1 if failures else 0)
