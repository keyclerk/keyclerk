# SPDX-License-Identifier: EUPL-1.2
"""Infer issues, gaps and contradictions from the lobby-and-homes seam register (docs/specs/lobby-homes.yaml).

Each check reads only the register, so a change to it re-runs every inference. Finding kinds:
  GAP            a seam or a lifecycle step that nothing decides yet
  INBOUND        a connection into a home started from outside it, to something that is not a declared public endpoint
  PUBLIC-SURFACE an external person reaching a home's desk, which the lobby design assumes is internal
  RETENTION      personal data reaching a place outside the homes with no retention or erasure rule named for it there
  NO-ACK         a state-changing seam with no acknowledgement or read-back
  NEGATIVE       a seam that must not exist has a live twin
  CONTRADICTION  two rules in the register that cannot both hold as written

    python tools/check_lobby_seams.py [--json]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
REGISTER = HERE / "lobby-homes.yaml"
if not REGISTER.exists():
    REGISTER = HERE.parent / "docs" / "specs" / "lobby-homes.yaml"

HOME_ZONES = {"home_a", "home_b"}
STATEFUL = ("deprovision", "revoked", "approval", "leaver", "membership")


def load(path: Path = REGISTER) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _pd(s) -> bool:
    return s["pd"] is True or s["pd"] == "yes"


def findings(reg: dict) -> list[dict]:
    comp, seams = reg["components"], reg["seams"]
    public = set(reg.get("public_endpoints", {}))
    zone = {k: v["zone"] for k, v in comp.items()}
    by_id = {s["id"]: s for s in seams}
    live = [s for s in seams if s["status"] != "negative"]
    out: list[dict] = []

    def add(kind, where, text):
        out.append({"kind": kind, "where": where, "text": text})

    for s in seams:
        if s["status"] == "gap":
            add("GAP", s["id"], f"{s['data']}: nothing decides who starts it, how it is authenticated or how it fails")

    for s in live:
        if s["status"] == "gap":
            continue
        fz, tz = zone[s["from"]], zone[s["to"]]
        outside = fz not in HOME_ZONES and str(s.get("init")) != "home" and not comp[s["from"]].get("internal")
        if tz in HOME_ZONES and outside and s["to"] not in public:
            if s["to"] == "desk" and fz == "people":
                add("PUBLIC-SURFACE", s["id"], f"{comp[s['from']]['label']} reaches the desk from outside: the desk is "
                    "internet-facing for externals, so the lobby is not the only pre-access public surface (0036 A3); "
                    "declare it, or give externals their desk view through the broker only")
            else:
                add("INBOUND", s["id"], f"{comp[s['from']]['label']} starts a connection into the home "
                    f"({comp[s['to']]['label']}), which is not a declared public endpoint (0036.4): declare it with its "
                    "record, or route it through one")
        dest = s["from"] if s.get("flow") == "in" else s["to"]
        rules = str(s["rules"])
        if _pd(s) and s["boundary"] and zone[dest] not in HOME_ZONES and not comp[dest].get("subject") \
                and "0028" not in rules and "0036.6" not in rules:
            add("RETENTION", s["id"], f"personal data ({s['data']}) reaches {comp[dest]['label']} with no retention or "
                "erasure rule named for it there")
        if str(s.get("ack")) in {"none", "-", "None"} and any(w in str(s["data"]).lower() for w in STATEFUL):
            add("NO-ACK", s["id"], f"{s['data']}: changes state but has no acknowledgement or read-back")

    for n in (s for s in seams if s["status"] == "negative"):
        for s in live:
            if s["id"] != n["id"] and zone[s["from"]] == zone[n["from"]] and zone[s["to"]] == zone[n["to"]] \
                    and s.get("init") == n.get("init"):
                add("NEGATIVE", n["id"], f"{s['id']} is a live twin of the forbidden seam {n['id']} ({n['data']})")

    for step in reg["lifecycle"]:
        bad = [i for i in step["seams"] if i not in by_id or by_id[i]["status"] == "gap"]
        if bad:
            add("GAP", step["step"], f"lifecycle step '{step['step']}' rests on {', '.join(bad)}, which nothing decides")

    # contradictions, each read from the register
    mailers = {s["from"] for s in live if s["to"] == "requester" and "domain" in str(s["auth"]).lower()}
    if len(mailers) > 1:
        add("CONTRADICTION", "L3 / H9", "two senders mail the requester (the lobby's possession code, the broker's "
            "invitation), while 0035 point 19 asks for one sending domain: one domain for both, or 0035.19 restated")
    if "X1" in by_id and any(k in str(s["rules"]) for s in seams for k in ("N26", "N27")):
        add("CONTRADICTION", "X1 / N26, N27", "an organisation working with two homes has two independent records (no "
            "cross-home index, N1): its agreement's end or its coordinator's departure in one home never reaches the "
            "other, although N26 and N27 treat the organisation as one")
    l2, l4, h11, h8 = (by_id.get(i) for i in ("L2", "L4", "H11", "H8"))
    if l2 and l4 and "rate limit" in str(l2["auth"]) and "dropped" in str(l4["data"]):
        add("CONTRADICTION", "L2 / L4", "rate limits per address need the address after the check, while 0036.6 drops "
            "it: count by a keyed hash under a key the lobby rotates daily, and say so")
    if l2 and h11 and "verification" in str(h11["data"]):
        add("CONTRADICTION", "L3 / H11", "the requester proves the same mailbox twice (the lobby's code, then the "
            "broker's verification): the broker trusts the home-signed possession record, or the double step is kept "
            "and explained")
    if any("15b" in str(s["rules"]) for s in seams):
        add("CONTRADICTION", "0036.2 / 0035.15b", "0036 offers invitation packages across homes, but a package is "
            "approved by one home's sponsor (15b): packages are per home; a cross-home offer is one package per home "
            "shown together")
    if h8 and l2 and "N30" in str(h8["rules"]) and "address" in str(l2["data"]):
        add("CONTRADICTION", "H8 / L4 / 0035.6a", "renewing the existing subject (N30) needs the home to match a lobby "
            "request to a person, and the lobby attests only an address, while 0035 6a keys nothing on the address: "
            "match by the home's keyed fact hash (0032 N1), the address being one fact among others")
    return out


def main(argv=None) -> int:
    reg = load()
    f = findings(reg)
    if argv and "--json" in argv:
        print(json.dumps(f, indent=1))
        return 0
    for x in f:
        print(f"{x['kind']:<14} {x['where']:<22} {x['text']}")
    kinds: dict[str, int] = {}
    for x in f:
        kinds[x["kind"]] = kinds.get(x["kind"], 0) + 1
    print(f"\n{len(reg['seams'])} seams, {len(reg['lifecycle'])} lifecycle steps; findings: "
          + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
