# SPDX-License-Identifier: EUPL-1.2
"""Derive the security properties of each place partners could reach the desk (docs/specs/desk-placements.yaml), under
the signer as it is today and with per-change actor proofs built:

- P-REACH   components the internet reaches whose own code runs before a sign-in
- P-READ    what a compromise of an internet-reachable component reads: its holdings, those of what it forwards to
            (a forwarded request runs there), and what it may read by calling others
- P-ADMIN   the administrative actions run in code a partner's request reaches
- P-ACT-AS  whom a compromise can act as at the signer: any actor (the signer believes the proposer's word) or only
            the signed-in partner (the signer verifies an actor proof)
- P-FORGE   who can sign in as anyone: whoever holds the broker's signing keys, and every component trusting the broker
            accepts that sign-in
- P-CROSS   one instance holds every partner's data and serves every partner: one partner's bug reaches another's
- P-IN      connections opened into the home zone from outside it
- P-STARVE  internet-driven proposals reach the signer's single writer: directly, or paced by a home-side puller
- P-DOWN    partner self-service needs the home up (the pull variant can keep taking requests and queue them)

    python tools/model_desk_placement.py [--json]
"""
import json
import sys
from pathlib import Path

import yaml

SPEC = Path(__file__).resolve().parent.parent / "docs" / "specs" / "desk-placements.yaml"
SIGNER = ("today", "proofs_built")


def components(spec: dict, name: str) -> dict:
    out = {k: dict(v) for k, v in spec["common"].items()}
    out.update({k: dict(v) for k, v in spec["placements"][name]["components"].items()})
    return out


def _check(comps: dict) -> None:
    for k, c in comps.items():
        for t in c.get("forwards", []) + [x["to"] for x in c.get("calls", [])] + c.get("trusts", []):
            if t not in comps:
                raise ValueError(f"{k} names {t}, which is not a component of this placement")


def properties(spec: dict, name: str, signer: str) -> dict:
    comps = components(spec, name)
    _check(comps)
    internet = sorted(k for k, c in comps.items() if "internet" in c["opened_by"])
    reach = [k for k in internet if comps[k].get("preauth")]

    def reads(k, seen=frozenset()):
        c, held = comps[k], set(comps[k]["holds"])
        for t in c.get("forwards", []):
            if t not in seen:
                held |= reads(t, seen | {k})
        for call in c.get("calls", []):
            if "read" in call["ops"] and call["to"] not in seen:
                held |= set(comps[call["to"]]["holds"])
        return held
    partner_facing = [k for k in internet if comps[k].get("serves_partners") and k not in ("lobby", "broker")]
    read = {k: sorted(reads(k)) for k in partner_facing}
    ran = set(partner_facing) | {t for k in partner_facing for t in comps[k].get("forwards", [])}
    proposes = [k for k in ran if any("propose" in c["ops"] for c in comps[k].get("calls", []))] \
        + [k for k in ran if comps[k].get("queues_for")]
    act_as = ("nobody" if not proposes else "any actor" if signer == "today" else "the signed-in partner only")
    forge = sorted(k for k, c in comps.items() if "broker" in c.get("trusts", []))
    cross = sorted(k for k in ran if comps[k].get("tenants") == "all" and set(comps[k]["holds"]) & {"partner_data"})
    opened_in = sorted(f"{z} -> {k}" for k, c in comps.items() if c["zone"] == "home"
                       for z in c["opened_by"] if z != "home")
    return {"P-REACH": reach, "P-READ": read, "P-ADMIN": any("admin_api" in comps[k]["holds"] for k in ran),
            "P-ACT-AS": act_as, "P-FORGE": forge, "P-CROSS": cross, "P-IN": opened_in,
            "P-STARVE": (False if not proposes else "paced by the home" if all(comps[k].get("queues_for") for k in proposes)
                         else "directly"), "P-DOWN": bool(proposes) and not any(comps[k].get("queues_for") for k in ran)}


def main(argv: list[str]) -> int:
    spec = yaml.safe_load(SPEC.read_text(encoding="utf-8"))
    out = {name: {s: properties(spec, name, s) for s in SIGNER} for name in spec["placements"]}
    if "--json" in argv:
        print(json.dumps(out, indent=1))
        return 0
    for name, by in out.items():
        print(f"== {name}: {spec['placements'][name]['label']}")
        for k, v in by["today"].items():
            other = by["proofs_built"][k]
            print(f"  {k:9} {v}" + (f"   (with proofs: {other})" if other != v else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
