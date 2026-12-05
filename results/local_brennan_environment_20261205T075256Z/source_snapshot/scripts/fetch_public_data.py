"""Download MITRE ATT&CK Enterprise techniques and save them as markdown docs.

    python scripts/fetch_public_data.py              # all active techniques (~650 docs)
    python scripts/fetch_public_data.py --limit 150  # smaller corpus for quick tests

Output goes to data/public/mitre/, tagged sensitivity: public.
"""
import argparse
import re
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config  # noqa: E402

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text)          # drop citation markers
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)     # markdown links -> text
    return re.sub(r"<[^>]+>", "", text).strip()


def technique_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def main(limit: int | None) -> None:
    print("Downloading ATT&CK bundle (~40 MB)...")
    bundle = requests.get(ATTACK_URL, timeout=180).json()
    techniques = [
        o for o in bundle["objects"]
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")
    ]
    techniques.sort(key=lambda o: technique_id(o) or "")
    if limit:
        techniques = techniques[:limit]

    out = config.PUBLIC_DIR / "mitre"
    out.mkdir(parents=True, exist_ok=True)
    for t in techniques:
        tid = technique_id(t)
        if not tid:
            continue
        tactics = ", ".join(p["phase_name"] for p in t.get("kill_chain_phases", []))
        platforms = ", ".join(t.get("x_mitre_platforms", []))
        body = [f"# {tid}: {t['name']}", "", f"Tactics: {tactics}", f"Platforms: {platforms}", "", clean(t.get("description", ""))]
        if t.get("x_mitre_detection"):
            body += ["", "## Detection", "", clean(t["x_mitre_detection"])]
        front = (
            f"---\ndoc_id: {tid}\ntitle: \"{t['name'].replace(chr(34), '')}\"\ndoc_type: mitre_technique\n"
            f"sensitivity: public\nowner: MITRE ATT&CK\n---\n\n"
        )
        (out / f"{tid.replace('.', '_')}.md").write_text(front + "\n".join(body), encoding="utf-8")
    print(f"Wrote {len(techniques)} technique docs to {out}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=None)
    main(ap.parse_args().limit)
