# SPDX-License-Identifier: EUPL-1.2
"""Guarded input at every seam: parser bombs, oversize, depth, identifiers, timestamps, text, URLs, responses."""
import io
import json

import pytest

from keyclerk import guard as G


def test_yaml_aliases_and_anchors_are_refused():
    bomb = "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b, *b]\n"
    with pytest.raises(G.InputRejected, match="anchors|aliases"):
        G.load_yaml_text(bomb)


def test_depth_size_and_nul_are_bounded():
    with pytest.raises(G.InputRejected, match="deeper"):
        G.load_yaml_text("x: " + "[" * 40 + "]" * 40)
    with pytest.raises(G.InputRejected, match="longer"):
        G.load_yaml_text("x: '" + "a" * (G.MAX_STRING + 1) + "'")
    with pytest.raises(G.InputRejected, match="NUL"):
        G.load_json_bytes(json.dumps({"x": "a\u0000b"}).encode())
    with pytest.raises(G.InputRejected, match="above"):
        G.load_json_bytes(b"[" + b"1," * (G.MAX_RESPONSE_BYTES // 2) + b"1]")


def test_json_constants_and_bad_encoding_are_refused():
    with pytest.raises(G.InputRejected):
        G.load_json_bytes(b'{"x": NaN}')
    with pytest.raises(G.InputRejected):
        G.load_json_bytes(b"\xff\xfe")


@pytest.mark.parametrize("bad", ['idp:a" or 1 eq "1', "a b", "../etc", "", "a" * 300, "x\ny", "<script>", None, 5])
def test_identifiers_refuse_injection_shapes(bad):
    with pytest.raises(G.InputRejected):
        G.ident(bad)


def test_identifiers_accept_real_anchors():
    for ok in ("idp:7c1f-ann", "fed:partnerworks:8812", "G-example-0001", "place:heverlee/main/0", "op:7a1e-oscar"):
        assert G.ident(ok) == ok


def test_timestamps_need_a_zone_and_text_refuses_controls():
    assert G.timestamp("2026-10-22T08:00:00Z").utcoffset().total_seconds() == 0
    with pytest.raises(G.InputRejected, match="zone"):
        G.timestamp("2026-10-22T08:00:00")
    with pytest.raises(G.InputRejected):
        G.text("reason‮evil")
    assert G.safe_for_log("a\nb\x1bc") == "a b?c"


def test_broker_urls():
    assert G.broker_url("https://id.example/") == "https://id.example"
    assert G.broker_url("http://localhost:8080") == "http://localhost:8080"
    userinfo = "https://user:pw" + "@id.example"          # built from parts: the leak gate flags anything shaped like an address
    for bad in ("http://id.example", userinfo, "ftp://x", "https://id.example/?a=1", "javascript:x"):
        with pytest.raises(G.InputRejected):
            G.broker_url(bad)


class _Resp:
    def __init__(self, body: bytes, ctype: str):
        self._b, self.headers = io.BytesIO(body), {"Content-Type": ctype}

    def read(self, n=-1):
        return self._b.read(n)


def test_responses_are_bounded_and_typed():
    assert G.read_response(_Resp(b'{"a": 1}', "application/scim+json")) == {"a": 1}
    with pytest.raises(G.InputRejected, match="not JSON"):
        G.read_response(_Resp(b"<html>", "text/html"))
    with pytest.raises(G.InputRejected, match="above"):
        G.read_response(_Resp(b"[" + b"1," * 100 + b"1]", "application/json"), max_bytes=50)


# --- the kept documents ------------------------------------------------------------------------------------------

@pytest.fixture
def parses(monkeypatch):
    """Counts real parses, from an empty store."""
    G._kept.clear()
    seen, real = [], G._parse_yaml
    monkeypatch.setattr(G, "_parse_yaml", lambda text, name: (seen.append(text), real(text, name))[1])
    yield seen
    G._kept.clear()


def test_an_identical_text_is_parsed_once_and_everyone_gets_their_own_copy(parses):
    text = "a: {b: [1, {c: x}], d: 2027-01-01, s: !!set {p, q}, o: !!omap [k: [1]]}\n"
    first = G.load_yaml_text(text)
    clean = repr(first)
    for _ in range(3):
        doc = G.load_yaml_text(text)
        assert repr(doc) == clean
        doc["a"]["b"][1]["c"] = "changed"
        doc["a"]["b"].append(2)
        doc["a"]["s"].add("z")
        doc["a"]["o"][0][1].append(2)
        doc["new"] = 1
    first["a"]["b"][1]["c"] = "changed too"      # the one that was parsed is its caller's own as well
    assert repr(G.load_yaml_text(text)) == clean
    assert len(parses) == 1


def test_a_text_that_differs_in_one_character_is_parsed_and_judged_itself(parses):
    good = "a: [1, 2]\n"
    assert G.load_yaml_text(good) == {"a": [1, 2]}
    for bad in ("a: &x [1, 2]\n", "a: [1, 2\n", "a: [1, 2]\n\t"):
        for _ in range(2):                       # a refusal is not kept either: it is refused again
            with pytest.raises(G.InputRejected):
                G.load_yaml_text(bad)
    assert list(G._kept) == [good] and len(parses) == 7


def test_malformed_text_the_faster_parser_would_accept_stays_refused():
    for bad in ("~\t", "|#", "a: &x 1", "a: [1]\nb: *x"):
        with pytest.raises(G.InputRejected):
            G.load_yaml_text(bad)


def test_what_is_kept_stays_within_its_bounds(parses, monkeypatch):
    for i in range(10):
        G.load_yaml_text(f"n: {i}")
    assert list(G._kept) == [f"n: {i}" for i in range(6, 10)]
    monkeypatch.setattr(G, "KEPT_CHARACTERS", 20)
    G.load_yaml_text("n: 123456789012")          # 15 characters: the older ones make room
    assert sum(map(len, G._kept)) <= 20 and "n: 123456789012" in G._kept
    G.load_yaml_text("n: " + "1" * 30)           # longer than the bound: never kept
    assert all(len(t) <= 20 for t in G._kept)


def test_threads_reading_the_same_and_other_texts_get_right_answers(parses):
    from concurrent.futures import ThreadPoolExecutor

    def read(i):
        doc = G.load_yaml_text(f"n: [{i % 6}]")
        doc["n"].append("mine")
        return doc == {"n": [i % 6, "mine"]}
    with ThreadPoolExecutor(8) as pool:
        assert all(pool.map(read, range(600)))
