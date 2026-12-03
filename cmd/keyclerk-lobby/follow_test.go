// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// Point 49: the requester sees when the request was sent, when the organisation received it, the state and who acts
// next, when the answer is due, and, once it is late, a reminder (at most once every three days) and the contacts.
func TestTheRequesterFollowsTheRequestAndCanRemindWhenLate(t *testing.T) {
	r := newRig(t)
	m := r.manifest("open")
	entry(m)["public"].(map[string]any)["contact"] = "access@acme.example"
	r.publish(m)
	b := r.browser()
	b.form("/", nil)
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"},
		"f_notify": {"yes"}})[0]
	got := openAll(t, r, r.home, "home-a", r.enc) // the home receives it ...
	if got[0]["fields"].(map[string]any)["notify"] != "yes" {
		t.Fatalf("the opt-in did not reach the home: %v", got[0]["fields"])
	}
	_, ans := r.post("/home/ack", r.signed(AckFormat, "/home/ack", map[string]any{"items": []any{
		map[string]any{"digest": r.l.state.Homes["home-a"].Queue[0].Digest, "outcome": "opened"}}}))
	if len(r.opened(ans)["acked"].([]any)) != 1 {
		t.Fatal("ack")
	}
	_, page := b.form("/status", url.Values{"ref": {ref}})
	if !strings.Contains(page, "Acme Logistics received it") || !strings.Contains(page, "Answer due") ||
		strings.Contains(page, "Send a reminder") {
		t.Fatalf("after the acknowledgement: %s", page)
	}
	// seven days later the answer (due after 7) is late: a reminder, the entry's contact
	*r.clock = r.clock.Add(8 * 24 * time.Hour)
	_, page = b.form("/status", url.Values{"ref": {ref}})
	if !strings.Contains(page, "The answer is overdue") || !strings.Contains(page, "Send a reminder") ||
		!strings.Contains(page, "access@acme.example") {
		t.Fatalf("when late: %s", page)
	}
	n := len(r.mail.sent)
	confirmed(t, r, b, "/start/remind", url.Values{"ref": {ref}, "address": {"zoe@example.org"}})
	var reminder map[string]any
	for _, a := range openAll(t, r, r.home, "home-a", r.enc) {
		if a["kind"] == KindRemind {
			reminder = a
		}
	}
	if reminder == nil || reminder["fields"].(map[string]any)["reference"] != ref || len(r.mail.sent) != n+1 {
		t.Fatalf("the reminder: %v", reminder)
	}
	if code, page := b.form("/start/remind", url.Values{"ref": {ref}, "address": {"zoe@example.org"}}); code != 400 ||
		!strings.Contains(page, "less than three days") {
		t.Fatalf("a second reminder at once: %d", code)
	}
	*r.clock = r.clock.Add(4 * 24 * time.Hour)
	if _, page := b.form("/status", url.Values{"ref": {ref}}); !strings.Contains(page, "Send a reminder") {
		t.Fatal("no reminder after three days")
	}
	// a final answer ends it: no overdue, no reminder
	st := r.signed(StatusFormat, "/home/status", map[string]any{"ref": ref, "serial": int64(1), "state": "approved",
		"who": "", "text": map[string]any{"en": "Welcome."}, "next_deadline": "", "keep_until": stamp(r.clock.Add(24 * time.Hour))})
	if code, ans := r.post("/home/status", st); code != 200 {
		t.Fatalf("status: %v", ans)
	}
	_, page = b.form("/status", url.Values{"ref": {ref}})
	if !strings.Contains(page, "Approved") || strings.Contains(page, "overdue") || strings.Contains(page, "Send a reminder") {
		t.Fatalf("after the answer: %s", page)
	}
	if code, _ := b.form("/start/remind", url.Values{"ref": {ref}, "address": {"zoe@example.org"}}); code != 400 {
		t.Fatal("a reminder after the answer")
	}
}

func TestALateDataProtectionRequestNamesTheAuthority(t *testing.T) {
	r := newRig(t)
	th, err := loadTheme(&Theme{AuthorityURL: "https://www.gegevensbeschermingsautoriteit.be",
		AuthorityName: map[string]string{"en": "Data Protection Authority", "nl": "Gegevensbeschermingsautoriteit"}})
	if err != nil {
		t.Fatal(err)
	}
	r.l.theme = th
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/privacy", nil)
	ref := confirmed(t, r, b, "/start/data_protection", url.Values{"entry": {entryID(r)}, "f_right": {"erasure"},
		"address": {"jeanne@example.org"}})[0]
	*r.clock = r.clock.Add(8 * 24 * time.Hour) // past the entry's own wait, within the legal month: not late
	if _, page := b.form("/nl/status", url.Values{"ref": {ref}}); strings.Contains(page, "te laat") {
		t.Fatal("a data-protection request late after 8 days; its deadline is the legal month")
	}
	*r.clock = r.clock.Add(24 * 24 * time.Hour)
	_, page := b.form("/nl/status", url.Values{"ref": {ref}})
	if !strings.Contains(page, "gegevensbeschermingsautoriteit") || !strings.Contains(page, "Gegevensbeschermingsautoriteit") {
		t.Fatalf("the authority: %s", page)
	}
	if _, err := loadTheme(&Theme{AuthorityURL: "javascript:alert(1)"}); err == nil {
		t.Error("a non-https authority accepted")
	}
}

// Point 50: an entry can name its application and the application's owner team; the pages say who answers, and a
// status can name the team as the one acting next.
func TestAnEntryNamesItsApplicationAndTeam(t *testing.T) {
	r := newRig(t)
	m := r.manifest("open")
	pub := entry(m)["public"].(map[string]any)
	pub["titles"] = map[string]any{"en": "Read access"}
	pub["application"] = map[string]any{"en": "Media archive"}
	pub["team"] = map[string]any{"en": "Archive team"}
	r.publish(m)
	m2 := r.manifest("open") // a second entry, so the choice is shown
	entry(m2)["id"] = "other"
	m2["entries"] = append(m["entries"].([]any), entry(m2))
	if code, ans := r.publish(m2); code != 200 {
		t.Fatalf("publish: %v", ans)
	}
	b := r.browser()
	if _, page := b.get("/en/access"); !strings.Contains(page, "Media archive, Archive team, Acme Logistics") {
		t.Fatalf("the choice does not say who answers: %s", page)
	}
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})[0]
	st := r.signed(StatusFormat, "/home/status", map[string]any{"ref": ref, "serial": int64(1), "state": "in_review",
		"who": "team", "text": map[string]any{}, "next_deadline": "", "keep_until": stamp(r.clock.Add(24 * time.Hour))})
	if code, ans := r.post("/home/status", st); code != 200 {
		t.Fatalf("status: %v", ans)
	}
	if _, page := b.form("/status", url.Values{"ref": {ref}}); !strings.Contains(page, "Who acts next: Archive team") {
		t.Fatalf("who acts next: %s", page)
	}
}

// Decision 0036 L3: the lobby names the organisation's own sending domain in advance, on the entry page, in the code
// mail and on the done page, so its invitation is not taken for phishing; a manifest naming the lobby's host is refused.
func TestTheOrganisationsSendingDomainIsNamedInAdvance(t *testing.T) {
	r := newRig(t)
	bad := r.manifest("open")
	entry(bad)["public"].(map[string]any)["sends_from"] = "lobby.example.org"
	if code, _ := r.publish(bad); code == 200 {
		t.Fatal("a sending domain that is the lobby's own was accepted")
	}
	upper := r.manifest("open")
	entry(upper)["public"].(map[string]any)["sends_from"] = "Acme.Example"
	if code, _ := r.publish(upper); code == 200 {
		t.Fatal("a sending domain in upper case was accepted")
	}
	m := r.manifest("open")
	entry(m)["public"].(map[string]any)["sends_from"] = "acme.example"
	if code, ans := r.publish(m); code != 200 {
		t.Fatalf("publish: %d %v", code, ans)
	}
	b := r.browser()
	b.form("/", nil)
	if _, page := b.get("/en/access/" + entryID(r)); !strings.Contains(page, "from an address at acme.example") {
		t.Fatalf("the entry page does not name the sending domain: %s", page)
	}
	confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})
	if !strings.Contains(r.mail.sent[0].body, "from an address at acme.example") ||
		!strings.Contains(r.mail.sent[0].body, "never sends an invitation itself") {
		t.Fatalf("the code mail does not name the sending domain: %s", r.mail.sent[0].body)
	}
	if _, page := b.get("/en/done"); !strings.Contains(page, "from an address at acme.example") {
		t.Fatalf("the done page does not name the sending domain: %s", page)
	}
}
