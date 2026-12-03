# SPDX-License-Identifier: EUPL-1.2
"""Edge protocol 1.8 (#53): under a ceiling the officer signed with `rolling`, a lease rolls in windows
of the ceiling's length instead of being dropped; the window is a pure function of the records and the clock."""
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import edge as E
from test_edge_sealer import ceiling, core, opened, seal  # noqa: F401  (core is a fixture)

T = datetime(2026, 12, 1, 9, 17, 23, tzinfo=timezone.utc)


def test_the_window_is_the_same_between_two_ticks_and_moves_at_the_tick():
    a = E.roll_window(24, T)
    assert a == E.roll_window(24, T + timedelta(minutes=50))                # one cut or another: the same window
    f0, u0 = a
    assert u0 - f0 == timedelta(hours=24) and f0 <= T - timedelta(seconds=E.SKEW) < u0
    later = E.roll_window(24, f0 + timedelta(hours=12, seconds=E.SKEW))     # the next tick, half the ceiling on
    assert later[0] == f0 + timedelta(hours=12) and later[1] == u0 + timedelta(hours=12)


def test_after_any_cut_a_window_has_at_least_half_its_length_less_the_skew_to_run():
    for hours in (1, 2, 8, 24, 24 * 30):
        for minutes in range(0, hours * 60, max(1, hours * 60 // 37)):
            now = T + timedelta(minutes=minutes)
            f, u = E.roll_window(hours, now)
            assert f <= now < u and u - now >= timedelta(hours=hours) / 2 - timedelta(seconds=E.SKEW)
            assert E.ceiling_hours(f, u) <= hours                       # what the edge measures, never over


def test_the_window_never_starts_before_the_membership_nor_ends_after_it():
    start, end = T - timedelta(minutes=10), T + timedelta(hours=3)
    f, u = E.roll_window(24, T, start, end)
    assert f == start and u == end


def test_a_ceiling_says_rolling_true_or_nothing(core):            # noqa: F811
    ok, doc = E.check_ceiling("plant-a", E.public_hex(core["officer"]), ceiling(core, rolling=True))
    assert not ok and doc["rolling"] is True
    for bad in (False, "yes", 1):
        errs, _ = E.check_ceiling("plant-a", E.public_hex(core["officer"]), ceiling(core, rolling=bad))
        assert errs == ["rolling: true, or absent"], bad
    errs, _ = E.check_ceiling("plant-a", E.public_hex(core["officer"]), ceiling(core, rolling=True, max_lease_hours=0))
    assert any("at least 1" in e for e in errs)


def test_an_agent_before_1_8_fails_closed_on_a_rolling_ceiling(core, monkeypatch):    # noqa: F811
    monkeypatch.setattr(E, "CEILING_OPTIONAL", {"unlock"})
    errs, _ = E.check_ceiling("plant-a", E.public_hex(core["officer"]), ceiling(core, rolling=True))
    assert errs and "optionally" in errs[0]


def test_under_a_short_ceiling_a_membership_rolls_instead_of_being_dropped(core):    # noqa: F811
    """The #53 case: a day-long ceiling drops a longer membership's lease; with rolling it carries a window of the
    ceiling, and the membership's end as `ends`."""
    short = {**E.opened(ceiling(core)), "max_lease_hours": 2}
    dropped = opened(core, seal(core, ceiling=E.seal_ceiling(core["officer"], short)))
    ann = core["a"]["ann"]
    assert not [x for x in dropped["leases"] if x["person"] == ann]
    body = opened(core, seal(core, serial=2, ceiling=E.seal_ceiling(core["officer"], {**short, "rolling": True})))
    got = [x for x in body["leases"] if x["person"] == ann]
    assert got, body["dropped"]
    for x in got:
        f, u = E._ts(x["from"]), E._ts(x["until"])
        assert E.ceiling_hours(f, u) <= 2 and f <= datetime.now(timezone.utc) < u
        assert "ends" in x and u <= E._ts(x["ends"])


def test_an_edge_refuses_a_window_past_its_membership_end(core):          # noqa: F811
    body_ceiling = ceiling(core, rolling=True, max_lease_hours=2)
    key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    f, u = E.roll_window(2, now)
    lease = {"lease_id": "L-1", "person": core["a"]["ann"], "target": "plc-ssh", "role": "operator", "class": "low",
             "roles": ["admins"], "from": E._iso(f), "until": E._iso(u), "ends": E._iso(u - timedelta(minutes=1))}
    b = E.build_bundle("plant-a", 1, now, {"low": 24}, [lease], [], [], body_ceiling,
                       {"modules": {}, "release": None, "entrypoints": []}, key)
    pins = {"edge": "plant-a", "bundle_key": E.public_hex(key), "officer_key": E.public_hex(core["officer"]),
            "release_key": None}
    errs, out = E.verify_bundle(b, pins, {}, now)
    assert not errs and out["refused_by_ceiling"] == ["L-1"] and not out["leases"]
    lease["ends"] = E._iso(u)
    b = E.build_bundle("plant-a", 2, now, {"low": 24}, [lease], [], [], body_ceiling,
                       {"modules": {}, "release": None, "entrypoints": []}, key)
    errs, out = E.verify_bundle(b, pins, {}, now)
    assert not errs and [x["lease_id"] for x in out["leases"]] == ["L-1"]


# --- the desk's side (Q4) ------------------------------------------------------

def _rolling_desk(tmp_path, hours=8):
    from test_edge_api import ceiling as api_ceiling
    from test_edges import EVA, INGRID, OFFICER_KEY, W, edge_desk, enrol
    from test_visits import FIXTURES
    desk = edge_desk(tmp_path, seed=FIXTURES / "records.yaml")
    desk.approve(W(INGRID), enrol(desk)["change_id"])
    desk.set_ceiling(W(EVA), "plant-a", {"ceiling": E.seal_ceiling(OFFICER_KEY, {**api_ceiling(1), "max_lease_hours": hours,
                                                                                    "rolling": True})})
    return desk


def test_under_a_rolling_ceiling_the_grant_warns_of_nothing(tmp_path):
    from test_edges import OWNER, W
    desk = _rolling_desk(tmp_path, hours=24)
    r = desk.propose(W(OWNER), {"action": "add_member", "group": "admins", "anchor": "idp:44aa-dirk", "days": 30,
                                "reason": "on call"})
    assert r["outcome"] in ("applied", "pending") and "warnings" not in r, r


def test_the_edge_view_shows_the_window_and_a_missed_step_is_an_incident_once(tmp_path):
    from test_edges import EVA, W
    desk = _rolling_desk(tmp_path, hours=8)
    real = desk.clock
    desk.edge_store.update_state("plant-a", last_served=E._iso(real()))
    view = next(x for x in desk.edges(W(EVA)) if x["edge_id"] == "plant-a")["rolling"]
    assert view["window_hours"] == 8 and view["step_hours"] == 4 and not view["overdue"]
    assert E._ts(view["next_tick"]) > real() and E._ts(view["ends_by"]) - real() >= timedelta(hours=4, seconds=-E.SKEW)
    assert desk.edge_silence() == []
    desk.clock = lambda: real() + timedelta(hours=4, minutes=1)
    try:
        assert desk.edge_silence() == ["plant-a"] and desk.edge_silence() == []          # said once
        kinds = [i["kind"] for i in desk.edge_store.incidents("plant-a")]
        assert kinds.count("renewal_overdue") == 1
    finally:
        desk.clock = real


def test_a_refused_pull_renews_nothing(tmp_path):
    desk = _rolling_desk(tmp_path)
    desk.edge_store.update_state("plant-a", last_pull=E._iso(desk.clock()))     # a pull the signer refused
    assert desk._rolling("plant-a", desk.edge_store.state("plant-a"))["last_served"] is None


def test_a_rolled_lease_removed_returned_and_removed_again_keeps_both_proofs(tmp_path):
    desk = _rolling_desk(tmp_path)
    s = desk.edge_store
    assert s.removals_add("plant-a", [{"lease_id": "L-1", "window": "2026-12-01T08:00:00Z"}], "2026-12-01T08:01:00Z") == 1
    assert s.removals_add("plant-a", [{"lease_id": "L-1", "window": "2026-12-01T08:00:00Z"}], "2026-12-01T08:02:00Z") == 0
    assert s.removals_add("plant-a", [{"lease_id": "L-1", "window": "2026-12-02T08:00:00Z"}], "2026-12-02T08:01:00Z") == 1


def test_a_rolling_edge_whose_adapter_cannot_extend_is_said_once(tmp_path):
    desk = _rolling_desk(tmp_path)
    old = {"product": "x", "version": "1", "capabilities": [], "adapter": []}
    desk._rolling_adapter("plant-a", old)
    desk._rolling_adapter("plant-a", old)
    assert [i["kind"] for i in desk.edge_store.incidents("plant-a")].count("rolling_without_extends") == 1
    desk._rolling_adapter("plant-a", {**old, "adapter": ["extends_grants"]})
    assert not desk.edge_store.state("plant-a").get("rolling_without_extends")


def test_edge_cli_writes_a_rolling_ceiling_and_says_what_it_means(capsys):
    import json
    from keyclerk import edge_cli
    assert edge_cli.main(["ceiling", "--edge", "plant-a", "--serial", "3", "--targets", "plc-ssh",
                          "--persons", "idp:x", "--max-lease-hours", "8", "--rolling"]) in (0, None)
    out = capsys.readouterr()
    assert json.loads(out.out)["rolling"] is True
    assert "at least 4 hours" in out.err and "dropped" not in out.err
