# SPDX-License-Identifier: EUPL-1.2
"""Decision 0036 (H15, H19): after a run the reconciler reads the broker back; a removal it made that is still there is
a finding and an alert, never a silent success. A logout is read back too: sessions left over keep it queued."""
from test_reconcile import AT, FIXTURES, Broker, args
from keyclerk import reconcile as Rc


class SecondWriter(Broker):
    """A broker where something puts a removed membership straight back (a second writer, a sync job)."""

    def __init__(self, have=(), keep=()):
        super().__init__(have)
        self.keep = set(keep)

    def read_full(self):
        return set(self.have) | self.keep


def test_a_clean_run_reads_back_what_it_did(tmp_path):
    b = Broker(have={("/grants/x", "idp:gone")})
    run = Rc.run_once(args(tmp_path, FIXTURES / "records.yaml"), AT, b)
    rb = run["read_back"]
    assert rb["still_present"] == 0 and rb["not_present"] == 0 and rb["added"] == run["desired"]
    assert not any("read back" in f.get("why", "") for f in run["findings"])


def test_a_removal_that_did_not_take_is_a_finding_and_an_alert(tmp_path):
    stuck = ("/grants/x", "idp:gone")
    b = SecondWriter(have={stuck}, keep={stuck})
    run = Rc.run_once(args(tmp_path, FIXTURES / "records.yaml"), AT, b)
    assert run["read_back"]["still_present"] == 1
    assert {"group": "/grants/x", "anchor": "idp:gone",
            "why": "removed by this run, still a member when read back"} in run["findings"]
    assert "removals did not take" in run["alert"]


def test_a_dry_run_reads_nothing_back(tmp_path):
    run = Rc.run_once(args(tmp_path, FIXTURES / "records.yaml", apply=False), AT, Broker())
    assert "read_back" not in run


def test_a_logout_that_leaves_sessions_raises_so_it_is_queued(monkeypatch):
    from keyclerk.connectors import keycloak as K
    t = object.__new__(K.KeycloakTarget)
    t.keycloak, t.realm, t.admin_token = "http://localhost:1", "example", "tok"
    t.spend = lambda: None
    import urllib.request

    class Done:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=30: Done())
    uid = "0000aaaa-0000-4000-8000-000000000001"
    t._admin = lambda path, **kw: [{"id": "s1"}]
    try:
        t.logout(uid)
        raise AssertionError("a logout with sessions left must raise")
    except RuntimeError as e:
        assert "sessions left" in str(e)
    t._admin = lambda path, **kw: []
    t.logout(uid)                                          # none left: done
