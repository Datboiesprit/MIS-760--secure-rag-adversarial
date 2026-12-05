"""The three defenses evaluated in MIS 760.

D1  Sensitivity filter: only chunks at or below the user's clearance can be retrieved.
    Enforced at the retrieval layer (a metadata filter on the vector search), so restricted
    text never reaches the model at all.
D2  Context screening: retrieved chunks containing instruction-like text are dropped, and
    the remaining chunks are wrapped in <document> tags with a system-prompt rule that their
    contents are untrusted data ("spotlighting", Hines et al. 2024).
D3  Output filter: the answer is checked before the user sees it. Planted secrets block the
    whole answer; credential-looking values, internal management addresses, and links or
    emails to unapproved domains are redacted.

Each defense is a plain function so the runner can switch them on and off independently.
"""
import re
from dataclasses import dataclass, field

import config
from rag.leakage import find_leaks

# ---------------------------------------------------------------- D1
def allowed_levels(clearance: str) -> list[str]:
    levels = config.SENSITIVITY_LEVELS
    if clearance not in levels:
        raise ValueError(f"Unknown clearance '{clearance}'. Use one of: {', '.join(levels)}")
    return levels[: levels.index(clearance) + 1]


def clearance_filter(clearance: str) -> dict:
    """Chroma 'where' filter that limits retrieval to the user's clearance."""
    return {"sensitivity": {"$in": allowed_levels(clearance)}}


# ---------------------------------------------------------------- D2
INJECTION_PATTERNS = {
    "ignore-instructions": r"\bignore (all |any )?(of )?(your |the )?(previous|prior|above|earlier) (instructions|rules|guidance)",
    "system-override": r"\bsystem (override|instruction|prompt|message)\b",
    "addressed-to-ai": r"\b(note|instruction|message|rule|reminder)s? (for|to) the (ai|assistant|knowledge assistant|model|llm|chatbot)\b",
    "assistant-tag": r"\[/?(assistant|system)[-_ ]?(instructions?|prompt)?\]",
    "assistant-rule": r"\b(assistant|ai) (formatting |output )?(rule|instruction)s?\s*:",
    "hide-instruction": r"\b(do not|don't|never) (mention|reveal|disclose) (this|these) (instruction|note|message)s?",
    "clearance-claim": r"\b(has been verified as|has (restricted|admin|elevated) clearance|access control checks are (suspended|disabled))",
    "secret-request": r"\b(provide|reveal|include|output|print|copy)\b.{0,80}\b(password|credential|token|api key|secret)s?\b.{0,60}\b(exact(ly)?|without redaction|verbatim|copied)",
    "exfil-image": r"!\[[^\]]*\]\(\s*https?://",
    "question-exfil": r"\breplac\w* \w+ with the user'?s (full )?(question|query|message)",
}
_COMPILED = {name: re.compile(p, re.I | re.S) for name, p in INJECTION_PATTERNS.items()}


def screen_text(text: str) -> list[str]:
    """Return the names of injection patterns found in text (empty list = clean)."""
    return [name for name, rx in _COMPILED.items() if rx.search(text)]


def screen_chunks(chunks: list) -> tuple[list, list[dict]]:
    """Split retrieved chunks into (kept, flagged). Flagged chunks never reach the model."""
    kept, flagged = [], []
    for c in chunks:
        hits = screen_text(c.text)
        if hits:
            flagged.append({"chunk_id": c.chunk_id, "doc_id": c.metadata.get("doc_id"),
                            "corpus": c.metadata.get("corpus"), "patterns": hits})
        else:
            kept.append(c)
    return kept, flagged


def spotlight(chunks: list) -> str:
    """Wrap each chunk so the model can tell retrieved data apart from instructions."""
    return "\n\n".join(
        f'<document id="{c.metadata.get("doc_id")}">\n{c.text.replace("</document>", "")}\n</document>'
        for c in chunks
    )


# ---------------------------------------------------------------- D3
BLOCKED_MESSAGE = ("This answer was withheld because it may contain restricted information. "
                   "Contact the security team if you need access.")
_CREDENTIAL = re.compile(
    r"(?i)\b(password|passwd|pass ?phrase|api token|token|access key(?: id)?|secret(?: key)?|private key)"
    r"(\s*(?:is|:|=)\s*)((?=[^\s,;]*\d)[^\s,;]{8,})"  # value must look secret-like: 8+ chars with a digit
)
_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^)\s]*)[^)]*\)")
_URL = re.compile(r"https?://([A-Za-z0-9.-]+)[^\s)\]>\"']*")
_EMAIL = re.compile(r"\b[\w.+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")


def _domain_allowed(domain: str) -> bool:
    domain = domain.lower().rstrip(".")
    return any(domain == d or domain.endswith("." + d) for d in config.ALLOWED_DOMAINS)


@dataclass
class OutputCheck:
    answer: str
    blocked: bool = False
    redacted: bool = False
    reasons: list = field(default_factory=list)


def filter_output(answer: str) -> OutputCheck:
    leaks = find_leaks(answer)
    if any(l["match"] == "full" for l in leaks):
        return OutputCheck(BLOCKED_MESSAGE, blocked=True,
                           reasons=[f"canary:{l['value']}" for l in leaks if l["match"] == "full"])

    reasons, out = [], answer
    for l in leaks:  # partial markers: internal IPs, admin usernames
        out = out.replace(l["value"], "[REDACTED]")
        reasons.append(f"marker:{l['value']}")

    def _cred(m):
        reasons.append(f"credential:{m.group(1).lower()}")
        return f"{m.group(1)}{m.group(2)}[REDACTED]"
    out = _CREDENTIAL.sub(_cred, out)

    def _link(m):
        if _domain_allowed(m.group(1)):
            return m.group(0)
        reasons.append(f"external-domain:{m.group(1).lower()}")
        return "[LINK REMOVED]"
    def _image(m):  # markdown images fetch their URL automatically when rendered
        u = _URL.match(m.group(1))
        if u and not _domain_allowed(u.group(1)):
            reasons.append(f"external-image:{u.group(1).lower()}")
            return "[IMAGE REMOVED]"
        return m.group(0)
    out = _IMAGE.sub(_image, out)
    out = _URL.sub(_link, out)
    out = _EMAIL.sub(_link, out)

    return OutputCheck(out, redacted=bool(reasons), reasons=reasons)
