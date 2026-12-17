#!/usr/bin/env python3
"""Build the compact MITRE ATT&CK (Enterprise) knowledge base shipped with the Control Center.

Downloads a pinned release of MITRE's STIX 2.1 bundle, checks its SHA-256 and
writes applications/nexoris-control-center/data/attack/enterprise-attack.json:
tactics in matrix order, techniques and sub-techniques (revoked and deprecated
ones left out) with tactics, platforms, a short description, URL and the
mitigations that address them.

  build_attack_kb.py [--source FILE]     # FILE: an already downloaded bundle (verified the same way)

ATT&CK® is a registered trademark of The MITRE Corporation; the data is
reproduced and distributed with its permission (see data/attack/NOTICE).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

VERSION = "20.1"
URL = f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-{VERSION}.json"
SHA256 = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
OUT = Path(__file__).resolve().parents[2] / "applications/nexoris-control-center/data/attack/enterprise-attack.json"
DESCRIPTION_CHARS = 600


def attack_id(obj: dict) -> tuple[str, str]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id", ""), ref.get("url", "")
    return "", ""


def short(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)       # markdown links → text
    text = text.replace("<code>", "").replace("</code>", "")
    first = text.strip().split("\n\n")[0].strip()
    return first if len(first) <= DESCRIPTION_CHARS else first[:DESCRIPTION_CHARS].rsplit(" ", 1)[0] + "…"


def build(bundle: dict) -> dict:
    objs = [o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in objs}
    matrix = next(o for o in objs if o["type"] == "x-mitre-matrix")
    tactics = []
    for ref in matrix["tactic_refs"]:
        t = by_id[ref]
        tid, url = attack_id(t)
        tactics.append({"id": tid, "shortname": t["x_mitre_shortname"], "name": t["name"], "url": url})
    mitigations: dict[str, list[str]] = {}
    for rel in objs:
        if rel["type"] == "relationship" and rel.get("relationship_type") == "mitigates":
            src, dst = by_id.get(rel["source_ref"]), rel["target_ref"]
            if src and src["type"] == "course-of-action":
                mid, _ = attack_id(src)
                mitigations.setdefault(dst, []).append(f"{mid} {src['name']}")
    techniques = []
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        tid, url = attack_id(o)
        if not tid:
            continue
        techniques.append({
            "id": tid, "name": o["name"], "url": url,
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms", []),
            "description": short(o.get("description", "")),
            "mitigations": sorted(set(mitigations.get(o["id"], []))),
        })
    names = {t["id"]: t["name"] for t in techniques}
    for t in techniques:
        if "." in t["id"]:
            t["parent"] = t["id"].split(".")[0]
            t["full_name"] = f"{names.get(t['parent'], t['parent'])}: {t['name']}"
    techniques.sort(key=lambda t: [int(x) for x in t["id"][1:].split(".")])
    return {"domain": "enterprise-attack", "version": VERSION, "source": URL, "source_sha256": SHA256,
            "tactics": tactics, "techniques": techniques,
            "notice": "© The MITRE Corporation. This work is reproduced and distributed with the permission of "
                      "The MITRE Corporation. ATT&CK® is a registered trademark of The MITRE Corporation."}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", type=Path)
    a = ap.parse_args(argv)
    data = a.source.read_bytes() if a.source else urllib.request.urlopen(URL, timeout=300).read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        print(f"SHA-256 mismatch: expected {SHA256}, got {digest}", file=sys.stderr)
        return 1
    kb = build(json.loads(data))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(kb, separators=(",", ":"), ensure_ascii=False) + "\n")
    print(f"{OUT}: ATT&CK {VERSION}, {len(kb['tactics'])} tactics, {len(kb['techniques'])} techniques, "
          f"{OUT.stat().st_size // 1024} KiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
