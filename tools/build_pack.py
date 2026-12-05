#!/usr/bin/env python3
"""Vendor tool: build and sign a content pack from the current states.py / content.py.
   tools/build_pack.py --version 2027.1 --released 2027-01-20 --notes notes.txt --key private.pem
notes.txt: one release note per line."""
import argparse, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import content, states
from content_pack import build, vtuple

ap = argparse.ArgumentParser()
ap.add_argument("--version", required=True); ap.add_argument("--released", required=True)
ap.add_argument("--notes", required=True); ap.add_argument("--key", required=True)
ap.add_argument("--with-federal", action="store_true", help="also ship federal questions/policies (use when HIPAA rules change)")
ap.add_argument("--out", default="dist")
a = ap.parse_args()
if vtuple(a.version) <= vtuple(states.BASE_VERSION):
    sys.exit(f"Version must be newer than the built-in {states.BASE_VERSION}; bump BASE_VERSION in states.py for new installs after release.")
payload = {"version": a.version, "released": a.released,
           "notes": [l.strip() for l in open(a.notes) if l.strip()],
           "states": json.loads(json.dumps(states.BUILTIN))}
if a.with_federal:
    payload["questions"] = json.loads(json.dumps(content.QUESTIONS))
    payload["policies"] = json.loads(json.dumps(content.POLICIES))
os.makedirs(a.out, exist_ok=True)
path = os.path.join(a.out, f"{a.version}.hapack")
open(path, "wb").write(build(payload, open(a.key, "rb").read()))
print("Wrote", path)
