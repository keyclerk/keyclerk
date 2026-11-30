# SPDX-License-Identifier: EUPL-1.2
"""Decision 0036 answer Q3: the lobby's byte-level vectors (tests/conformance/lobby-crypto.json) are what
tools/gen_lobby_conformance.py writes from the Python engine, so the Go lobby (go/kccanon) replays Python's real answers."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "tests" / "conformance" / "lobby-crypto.json"


def test_the_committed_vectors_are_what_the_generator_writes(tmp_path, monkeypatch):
    before = FILE.read_text(encoding="utf-8")
    try:
        subprocess.run([sys.executable, str(ROOT / "tools" / "gen_lobby_conformance.py")], check=True,
                       capture_output=True)
        assert FILE.read_text(encoding="utf-8") == before, "regenerate: python tools/gen_lobby_conformance.py"
    finally:
        FILE.write_text(before, encoding="utf-8", newline="\n")


def test_the_vectors_cover_refusals_on_every_layer():
    d = json.loads(FILE.read_text(encoding="utf-8"))
    assert sum(not c["ok"] for c in d["canonical"]) >= 8
    assert len(d["seal"]["refusals"]) >= 6
    names = {r["name"] for r in d["relay"]["refusals"]}
    assert "a low-order ephemeral key (all zero)" in names and "another context" in names
