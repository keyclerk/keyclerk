# SPDX-License-Identifier: EUPL-1.2
"""The home's own mail to a lobby requester (decisions 0036 point 49 and 0042 point 3).

The lobby promises in its code mail that it never sends an invitation itself, and keeps no addresses: what the home
has to say by mail, the home sends, from its own named address, through its smarthost.

    from_config(cfg) -> Mailer | None      the `mail` section of the lobby configuration; None sends nothing
    status_mail(rec, state, lobby_url)     subject and body for a status change the requester asked to be mailed about
    invitation_mail(rec, link, until)      subject and body for an approved invitation: always sent, it is the answer

    mail:
      from: access@home.example            the address the lobby's code mail names in advance (mail.code.sender)
      smarthost: smtp.home.example:587     STARTTLS required; port 465 is implicit TLS
      user: keyclerk                       optional
      password_file: /run/secrets/smtp     optional; the password never sits in the configuration
      dev_dir: /tmp/kc-mail                demos and tests only: each mail is a file, nothing is sent

A mail holds no status text of the home's people, no names and no reasons: only that there is news, and where to
read it. The invitation mail holds the link, which is half of the binding; the code never goes by mail.
"""
from __future__ import annotations

import re
import secrets
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from pathlib import Path

ADDRESS = re.compile(r"[^@\s<>\"]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}")

STATE_WORDS = {
    "en": {"in_review": "it is being reviewed", "needs_evidence": "something is asked of you",
           "approved": "it was approved", "refused": "it was not granted", "withdrawn": "it was withdrawn",
           "ask_again": "you are asked to send it again", "expired": "it expired", "answered": "it was answered"},
    "nl": {"in_review": "ze wordt bekeken", "needs_evidence": "er wordt iets van u gevraagd",
           "approved": "ze werd goedgekeurd", "refused": "ze werd niet toegestaan", "withdrawn": "ze werd ingetrokken",
           "ask_again": "u wordt gevraagd ze opnieuw te sturen", "expired": "ze is verlopen",
           "answered": "ze werd beantwoord"},
    "fr": {"in_review": "elle est en cours d'examen", "needs_evidence": "quelque chose vous est demandé",
           "approved": "elle a été approuvée", "refused": "elle n'a pas été accordée", "withdrawn": "elle a été retirée",
           "ask_again": "il vous est demandé de l'envoyer à nouveau", "expired": "elle a expiré",
           "answered": "elle a reçu une réponse"},
}
TEXTS = {
    "en": {"status.subject": "News on your request",
           "status.body": "There is news on your request {ref}: {words}.\n\nRead it on the status page: {url}\n"
                          "Type your reference there.\n\nYou get this mail because you asked for it when you sent "
                          "the request.\n",
           "invite.subject": "Your invitation",
           "invite.body": "Your request {ref} was accepted. Accept your invitation by {until}:\n\n{link}\n\n"
                          "Sign in with your organisation's account, then type the code your sponsor gives you by "
                          "phone or in person. The code never comes by mail.\n\nIf you did not ask for access, ignore "
                          "this mail: nothing happens.\n"},
    "nl": {"status.subject": "Nieuws over uw aanvraag",
           "status.body": "Er is nieuws over uw aanvraag {ref}: {words}.\n\nLees het op de statuspagina: {url}\n"
                          "Typ daar uw referentie.\n\nU krijgt deze mail omdat u erom vroeg toen u de aanvraag "
                          "stuurde.\n",
           "invite.subject": "Uw uitnodiging",
           "invite.body": "Uw aanvraag {ref} werd aanvaard. Aanvaard uw uitnodiging vóór {until}:\n\n{link}\n\n"
                          "Meld u aan met de account van uw organisatie en typ dan de code die uw sponsor u "
                          "telefonisch of persoonlijk geeft. De code komt nooit per mail.\n\nVroeg u geen toegang, "
                          "negeer deze mail dan: er gebeurt niets.\n"},
    "fr": {"status.subject": "Du nouveau sur votre demande",
           "status.body": "Il y a du nouveau sur votre demande {ref} : {words}.\n\nLisez-le sur la page de suivi : "
                          "{url}\nTapez-y votre référence.\n\nVous recevez ce mail parce que vous l'avez demandé en "
                          "envoyant la demande.\n",
           "invite.subject": "Votre invitation",
           "invite.body": "Votre demande {ref} a été acceptée. Acceptez votre invitation avant le {until} :\n\n"
                          "{link}\n\nConnectez-vous avec le compte de votre organisation, puis tapez le code que votre "
                          "parrain vous donne par téléphone ou en personne. Le code ne vient jamais par mail.\n\nSi "
                          "vous n'avez pas demandé d'accès, ignorez ce mail : rien ne se passe.\n"},
}


def _lang(rec: dict) -> str:
    return rec.get("lang") if rec.get("lang") in TEXTS else "en"


def status_mail(rec: dict, state: str, lobby_url: str) -> tuple[str, str] | None:
    """A status change the requester asked to be mailed about (the form's notify), or None for one not worth a mail."""
    lg = _lang(rec)
    words = STATE_WORDS[lg].get(state)
    if words is None:
        return None
    t = TEXTS[lg]
    return t["status.subject"], t["status.body"].format(ref=rec["reference"], words=words,
                                                         url=lobby_url.rstrip("/") + f"/{lg}/status")


def invitation_mail(rec: dict, link: str, until: str) -> tuple[str, str]:
    t = TEXTS[_lang(rec)]
    return t["invite.subject"], t["invite.body"].format(ref=rec["reference"], link=link, until=until[:10])


class Smarthost:
    def __init__(self, sender: str, host: str, port: int, user: str | None = None, password: str | None = None,
                 timeout: float = 20.0):
        self.sender, self.host, self.port, self.user, self.password, self.timeout = \
            sender, host, port, user, password, timeout

    def send(self, to: str, subject: str, body: str) -> None:
        msg = _message(self.sender, to, subject, body)
        ctx = ssl.create_default_context()
        if self.port == 465:
            with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=ctx) as s:
                self._deliver(s, msg)
            return
        with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as s:
            s.starttls(context=ctx)                    # never in the clear: refused if the smarthost cannot
            self._deliver(s, msg)

    def _deliver(self, s, msg) -> None:
        if self.user:
            s.login(self.user, self.password or "")
        s.send_message(msg)


class DirMailer:
    """Each mail as a file: demos and tests only; nothing leaves the machine."""

    def __init__(self, sender: str, directory: str | Path):
        self.sender, self.dir = sender, Path(directory)

    def send(self, to: str, subject: str, body: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / f"{secrets.token_hex(8)}.eml").write_bytes(bytes(_message(self.sender, to, subject, body)))


def _message(sender: str, to: str, subject: str, body: str) -> EmailMessage:
    if not ADDRESS.fullmatch(to or ""):
        raise ValueError("not a mail address")
    msg = EmailMessage()
    msg["From"] = formataddr(("", sender))
    msg["To"] = to
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1])
    msg["Auto-Submitted"] = "auto-generated"           # RFC 3834: no auto-replies back
    msg.set_content(body)
    return msg


def from_config(cfg: dict | None):
    """The mailer the lobby configuration names, or None (the home then mails nothing; the status page still says it
    all)."""
    if not cfg:
        return None
    sender = str(cfg.get("from") or "")
    if not ADDRESS.fullmatch(sender):
        raise ValueError("mail.from is the home's own sending address, the one the lobby names in its code mail")
    if cfg.get("dev_dir"):
        return DirMailer(sender, cfg["dev_dir"])
    host, _, port = str(cfg.get("smarthost") or "").rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("mail.smarthost is host:port")
    pw = Path(cfg["password_file"]).read_text(encoding="utf-8").strip() if cfg.get("password_file") else None
    return Smarthost(sender, host, int(port), cfg.get("user"), pw)
