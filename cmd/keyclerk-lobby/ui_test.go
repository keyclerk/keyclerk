// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// The design pass of 2026-11-28: every step says where you are and what comes next; errors link to their field and
// mark it; the code page repeats the address typed and when the code stops; the done page starts the timeline the
// status page continues; Windows high contrast keeps the controls.
func TestThePagesSayWhereYouAreAndWhatComesNext(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	_, page := b.get("/en/access") // one entry: straight to the details, step 2
	for _, want := range []string{"Step 2 of 4: Details", "Next: we email you a code", `<span class="opt">(optional)</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("details page lacks %q", want)
		}
	}
	code, page := b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"not-an-address"}})
	if code != 400 || !strings.Contains(page, `<h2 id="error-title">There is a problem</h2>`) ||
		!strings.Contains(page, `<a href="#address">`) || !strings.Contains(page, `aria-invalid="true"`) ||
		!strings.Contains(page, `<title>Error: `) {
		t.Fatalf("error summary: %d %s", code, page)
	}
	_, page = b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})
	// the rig's clock is 12:00 UTC: 12:15 UTC is 13:15 in Brussels in winter
	if !strings.Contains(page, "a code is on its way to zoe@example.org") || !strings.Contains(page, "It works until 13:15") ||
		!strings.Contains(page, "Step 3 of 4: Code") || !strings.Contains(page, "<button>Confirm my request</button>") {
		t.Fatalf("code page: %s", page)
	}
	c := codeRe.FindStringSubmatch(r.mail.sent[0].body)[1]
	_, page = b.form("/confirm", url.Values{"code": {c}})
	if !strings.Contains(page, `class="timeline"`) || !strings.Contains(page, "You sent the request") ||
		!strings.Contains(page, "Waiting for Acme Logistics to pick it up") || strings.Contains(page, "step-next") {
		t.Fatalf("done page timeline: %s", page)
	}
	if !strings.Contains(lobbyCSS, "forced-colors:active") {
		t.Error("no rules for Windows high contrast")
	}
}

func TestTheStatusPageOpensWithOneSentence(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})[0]
	if _, page := b.form("/nl/status", url.Values{"ref": {ref}}); !strings.Contains(page,
		`<p class="summary" role="status">Verstuurd. Wacht tot Acme Logistics ze oppikt; antwoord verwacht tegen`) {
		t.Fatalf("summary: %s", page)
	}
}

// Found in the walk: a home that publishes a status before acknowledging made the page say both "waiting to be picked
// up" and "waiting for something from you". A status proves the home has it, and a request for the requester leads.
func TestAStatusBeforeTheAcknowledgementReadsAsReceived(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})[0]
	st := r.signed(StatusFormat, "/home/status", map[string]any{"ref": ref, "serial": int64(1), "state": "needs_evidence",
		"who": "you", "text": map[string]any{"en": "Show your ID at reception."}, "next_deadline": "",
		"keep_until": stamp(r.clock.Add(24 * time.Hour))})
	r.post("/home/status", st)
	_, page := b.form("/status", url.Values{"ref": {ref}})
	if strings.Contains(page, "to pick it up") || !strings.Contains(page, "Acme Logistics received it") ||
		!strings.Contains(page, "Something is needed from you: Show your ID at reception.") {
		t.Fatalf("status before the acknowledgement: %s", page)
	}
}
