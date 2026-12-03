# SPDX-License-Identifier: EUPL-1.2
"""Decision 0042: an accepted lobby access request becomes an invitation the sponsor proposes and a manager of the
entry's group approves; the signer keeps only the HMACs of its link and code; the person redeems it at the home with
both and a verified address, and one signed change makes the engagement and its acceptance; the lobby request closes."""
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import engagements as G
from keyclerk import invitations as I
from keyclerk import lifecycle as L
from keyclerk.desk import Desk, Refusal
from keyclerk.lobby import intake as LI
from keyclerk.signer import SignerRefused

from test_lobby_intake import CFG, FakeLobby, pull, req
from test_seats import Clock, _seed

ORG = "https://login.partnerworks.example/realms/staff"
ANN, DIRK, OWNER = "idp:7c1f-ann", "idp:44aa-dirk", "idp:2b9e-owner"     # ANN manages office: the visitors entry
HUGO = {"anchor": "ext:9e9e-hugo", "roles": [], "amr": ["pwd", "otp"], "email": "hugo@example.net",
        "email_verified": True, "idp": "partnerworks"}


def W(a):
    return {"anchor": a, "roles": []}


@pytest.fixture
def desk(tmp_path):
    from datetime import datetime, timezone
    from keyclerk.signer import Signer
    from keyclerk.store.log_desk import LogStore
    signer = Signer(Ed25519PrivateKey.generate(), tmp_path / "signer")
    clock = Clock()
    clock.t = datetime.now(timezone.utc).replace(microsecond=0)       # the signer judges on its own (real) clock
    d = Desk(LogStore(tmp_path / "store", signer, _seed(tmp_path)), clock=clock)
    d.lobby = LI.Intake(d, CFG, client=FakeLobby())
    doc = d.store.load()                                   # DIRK, the sponsor, holds an employee engagement
    dirk = d._anchor(DIRK)
    e = G.make(d.store, dirk, {"kind": "employee", "organisation": "home", "start": _day(d, -1), "by": dirk,
                               "approved_by": []})
    doc.setdefault("engagements", []).append(e)
    next(o for o in doc["connected_organisations"] if o["issuer"] == ORG)["broker_alias"] = "partnerworks"
    d.store.commit(doc, {"change_id": "C-seed-dirk", "action": "seed", "actor": d._anchor(OWNER),
                         "outcome": "applied"})
    yield d
    d.store.close()
    signer.close()


def _day(d, n):
    return (d.clock() + timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _accepted(desk):
    pull(desk, req(desk, 1))
    desk.lobby_open(W(ANN), "r-0000000000000001")
    desk.lobby_decide(W(ANN), "r-0000000000000001", {"outcome": "accept"})


def _invited(desk):
    _accepted(desk)
    out = desk.propose(W(DIRK), {"action": "invite", "request": "r-0000000000000001", "kind": "contractor",
                                 "organisation": ORG, "end": _day(desk, 90)})
    assert out["outcome"] == "applied", out
    iid = desk.store.load()["invitations"][-1]["invitation_id"]
    out = desk.propose(W(ANN), {"action": "approve_invitation", "invitation": iid})
    assert out["outcome"] == "applied", out
    rec = desk.store.aside_get("lobby_requests", "r-0000000000000001")
    link = rec["outbox"][-1]["link"]
    assert link in next(iter(rec["outbox"][-1]["text"].values()))                  # on the status page too
    token = link.split("#/invite/", 1)[1].split(".", 1)[1]
    code = desk.invitation_code(W(DIRK), iid)["code"]
    return iid, token, code


def test_an_accepted_request_becomes_an_engagement_end_to_end(desk):
    iid, token, code = _invited(desk)
    doc = desk.store.load()
    a = doc["invitation_approvals"][-1]
    assert I.HEX64.fullmatch(a["token_hmac"]) and a["token_hmac"] != "0" * 64        # the signer filled them
    assert token not in str(doc) and code not in str(doc)                           # neither secret is kept
    with pytest.raises(Refusal, match="shown already"):
        desk.invitation_code(W(DIRK), iid)                                            # the code, once
    out = desk.propose(HUGO, {"action": "redeem_invitation", "invitation": iid, "token": token, "code": code.lower()})
    assert out["outcome"] == "applied", out
    doc = desk.store.load()
    eng = next(e for e in doc["engagements"] if e["engagement_id"] == doc["invitations"][-1]["engagement"])
    assert L.derive(doc, desk.store, eng["engagement_id"], desk.clock())["access"]
    rec = desk.store.aside_get("lobby_requests", "r-0000000000000001")
    assert rec["state"] == "done" and rec["outbox"][-1]["state"] == "approved"
    assert I.state(doc, iid, desk.clock()) == "redeemed"


def test_the_sponsor_does_not_approve_their_own_invitation(desk):
    _accepted(desk)
    desk.propose(W(DIRK), {"action": "invite", "request": "r-0000000000000001", "kind": "contractor",
                           "organisation": ORG, "end": _day(desk, 90)})
    iid = desk.store.load()["invitations"][-1]["invitation_id"]
    out = desk.propose(W(DIRK), {"action": "approve_invitation", "invitation": iid})
    assert out["outcome"] == "refused" and any("point 19" in r for r in out["reasons"]), out


def test_a_wrong_code_counts_against_that_person_and_five_void_it_for_them(desk):
    iid, token, code = _invited(desk)
    for _ in range(I.MAX_WRONG):
        with pytest.raises((Refusal, SignerRefused)):
            desk.propose(HUGO, {"action": "redeem_invitation", "invitation": iid, "token": token, "code": "AAAAAAAA"})
    with pytest.raises(Refusal, match="void for you"):
        desk.propose(HUGO, {"action": "redeem_invitation", "invitation": iid, "token": token, "code": code})
    assert I.state(desk.store.load(), iid, desk.clock()) == "invited"                # nothing in the log changed


def test_another_address_or_none_does_not_redeem(desk):
    iid, token, code = _invited(desk)
    with pytest.raises(Refusal, match="another address"):
        desk.propose({**HUGO, "email": "mallory@example.net"}, {"action": "redeem_invitation", "invitation": iid,
                                                                "token": token, "code": code})
    with pytest.raises(Refusal, match="sponsor confirms"):
        desk.propose({**HUGO, "email_verified": False}, {"action": "redeem_invitation", "invitation": iid,
                                                         "token": token, "code": code})
    out = desk.propose(W(DIRK), {"action": "confirm_redemption", "invitation": iid, "code": code})
    assert out["outcome"] == "applied", out
    red = desk.store.load()["invitation_redemptions"][-1]
    assert red.get("confirmed_by") == desk._anchor(DIRK)


def test_secrets_are_strong_and_their_digests_keyed():
    token, code = I.new_secrets()
    assert I.TOKEN.fullmatch(token) and I.CODE.fullmatch(code)
    assert I.digest(b"k" * 32, "code", "IV-1", code) != I.digest(b"j" * 32, "code", "IV-1", code)
    assert I.normal_code(" ab-cd efgh ") == "ABCDEFGH"


def test_a_sign_in_through_another_organisation_does_not_redeem(desk):
    iid, token, code = _invited(desk)
    for idp, why in (("otherco", "another organisation"), (None, "does not say which organisation")):
        with pytest.raises(Refusal, match=why):
            desk.propose({**HUGO, "idp": idp}, {"action": "redeem_invitation", "invitation": iid, "token": token,
                                                "code": code})
    out = desk.propose(HUGO, {"action": "redeem_invitation", "invitation": iid, "token": token, "code": code})
    assert out["outcome"] == "applied", out
    acc = desk.store.load()["activations"][-1]
    assert acc["idp"] == "partnerworks"


def test_without_a_broker_alias_the_issuer_cannot_be_checked(desk):
    iid, token, code = _invited(desk)
    doc = desk.store.load()
    next(o for o in doc["connected_organisations"] if o["issuer"] == ORG).pop("broker_alias")
    desk.store.commit(doc, {"change_id": "C-no-alias", "action": "seed", "actor": desk._anchor(OWNER),
                            "outcome": "applied"})
    with pytest.raises(Refusal, match="broker_alias"):
        desk.propose(HUGO, {"action": "redeem_invitation", "invitation": iid, "token": token, "code": code})


def test_redemption_tries_are_rate_limited_before_the_signer(desk):
    iid, token, code = _invited(desk)
    from keyclerk.desk import Throttled
    seen = []
    for _ in range(I.TRIES_PER_PERSON[0] + 1):
        try:
            desk.propose({**HUGO, "email": "x@example.net"}, {"action": "redeem_invitation", "invitation": iid,
                                                              "token": token, "code": code})
        except Throttled:
            seen.append("throttled")
        except Refusal:
            seen.append("refused")
    assert seen[-1] == "throttled" and seen.count("refused") == I.TRIES_PER_PERSON[0]


def test_the_sponsor_cancels_and_the_lobby_request_closes(desk):
    iid, token, code = _invited(desk)
    with pytest.raises(Refusal, match="cancels an invitation"):
        desk.propose(W("idp:91d0-bert"), {"action": "cancel_invitation", "invitation": iid})   # no say over it
    out = desk.propose(W(DIRK), {"action": "cancel_invitation", "invitation": iid})
    assert out["outcome"] == "applied", out
    assert I.state(desk.store.load(), iid, desk.clock()) == "cancelled"
    out = desk.propose(HUGO, {"action": "redeem_invitation", "invitation": iid, "token": token, "code": code})
    assert out["outcome"] == "refused" and any("cancelled" in r for r in out["reasons"]), out
    assert desk.invitation_sweep() == 1
    rec = desk.store.aside_get("lobby_requests", "r-0000000000000001")
    assert rec["state"] == "refused" and rec["outbox"][-1]["state"] == "refused"
    assert "sponsor" not in str(rec["outbox"][-1]["text"])         # neutral: never why, never by whom
    assert desk.invitation_sweep() == 0


def test_an_invitation_whose_organisation_agreement_ended_is_void(desk):
    iid, _, _ = _invited(desk)
    doc = desk.store.load()
    next(o for o in doc["connected_organisations"] if o["issuer"] == ORG)["agreement_end"] = _day(desk, -1)
    desk.store.commit(doc, {"change_id": "C-agreement", "action": "seed", "actor": desk._anchor(OWNER),
                            "outcome": "applied"})
    doc = desk.store.load()
    assert I.state(doc, iid, desk.clock()) == "invited"           # without the details store: not judged
    assert I.state(doc, iid, desk.clock(), desk.store) == "void"
    assert desk.invitation_sweep() == 1


def test_the_home_mails_the_invitation_and_never_the_code(desk, tmp_path):
    from keyclerk.lobby import mail
    desk.lobby.mailer = mail.DirMailer("access@home.example", tmp_path / "mail")
    iid, token, code = _invited(desk)
    desk.lobby._flush()
    mails = [p.read_text(encoding="utf-8") for p in (tmp_path / "mail").glob("*.eml")]
    assert len(mails) == 1 and token in mails[0] and code not in mails[0]            # the link, never the code
    assert "access@home.example" in mails[0] and "Auto-Submitted: auto-generated" in mails[0]


def test_a_status_mail_goes_only_to_a_requester_who_asked_for_it(desk, tmp_path):
    from keyclerk.lobby import mail
    rec = {"reference": "r-0000000000000009", "lang": "nl", "address": "a@example.net", "fields": {}}
    m = mail.DirMailer("access@home.example", tmp_path / "m")
    desk.lobby.mailer = m
    desk.lobby._mail(rec, {"state": "refused"})
    assert not (tmp_path / "m").exists()                                             # not asked for: nothing
    desk.lobby._mail({**rec, "fields": {"notify": "yes"}}, {"state": "refused"})
    body = next((tmp_path / "m").glob("*.eml")).read_text(encoding="utf-8")
    assert "r-0000000000000009" in body and "http://lobby.invalid/nl/status" in body


def test_an_account_made_at_the_home_redeems_only_an_individual_invitation_that_allows_it(desk):
    _accepted(desk)
    with pytest.raises(Refusal, match="individual"):
        desk.propose(W(DIRK), {"action": "invite", "request": "r-0000000000000001", "kind": "contractor",
                               "organisation": ORG, "end": _day(desk, 90), "self_registration": True})
    assert I.issuer_error({}, {"organisation": "individual"}, None, {}) is not None
    assert I.issuer_error({}, {"organisation": "individual"}, None, {"self_registration": True}) is None
    assert I.issuer_error({}, {"organisation": "individual"}, "someidp", {}) is None


def test_a_refused_invitation_leaves_the_request_free_to_invite_again(desk):
    """The live walk of 2026-12-03: a sponsor without a sponsoring engagement proposed, the desk refused ("nothing was
    changed"), yet the request named the invitation that never was, so nobody could invite from it again."""
    _accepted(desk)
    body = {"action": "invite", "request": "r-0000000000000001", "kind": "contractor", "organisation": ORG,
            "end": _day(desk, 90)}
    out = desk.propose(W(ANN), body)                       # ANN holds no engagement that may sponsor
    assert out["outcome"] == "refused", out
    assert "invitation" not in desk.store.aside_get("lobby_requests", "r-0000000000000001")
    out = desk.propose(W(DIRK), body)
    assert out["outcome"] == "applied", out
    iid = desk.store.load()["invitations"][-1]["invitation_id"]
    assert desk.store.aside_get("lobby_requests", "r-0000000000000001")["invitation"] == iid


def test_an_approvers_proof_holds_over_the_digests_the_signer_fills_in():
    """The live walk of 2026-12-03: the approver signs the approval as the desk shows it (digests still zero); the
    signer fills the token and code digests before it checks that proof, so they are not part of what is signed."""
    from keyclerk import approvals
    rec = {"approval_id": "IA-home-0001", "invitation": "IV-home-0001", "by": "kc:ab", "at": "2026-12-03T06:24:00Z",
           "accept_by": "2026-12-17T06:24:00Z", "code_until": "2026-12-06T06:24:00Z",
           "token_hmac": "0" * 64, "code_hmac": "0" * 64}
    filled = {**rec, "token_hmac": "a" * 64, "code_hmac": "b" * 64}
    s = approvals.statement("home", [("invitation_approvals", rec)], "kc:ab", purpose="proposal")
    assert s == approvals.statement("home", [("invitation_approvals", filled)], "kc:ab", purpose="proposal")
    assert s != approvals.statement("home", [("invitation_approvals", {**rec, "accept_by": "2026-12-31T00:00:00Z"})],
                                    "kc:ab", purpose="proposal")             # what the approver saw stays bound
