// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"keyclerk.invalid/kccanon"
)

var tinyPNG = append([]byte("\x89PNG\r\n\x1a\n"), []byte("not really a picture, but the lobby checks only the kind")...)

func approve(r *rig, logo []byte) {
	pub := kccanon.PublicHex(r.home)
	h := r.l.verifier.Homes[pub]
	h.ApprovedLogos = append(h.ApprovedLogos, hex.EncodeToString(sha256Of(logo)))
	r.l.verifier.Homes[pub] = h
}

func TestAnUnlistedEntryIsNeverShownButItsCodeReachesIt(t *testing.T) {
	r := newRig(t)
	m := r.manifest("package", "INVITE-2026-77")
	entry(m)["public"].(map[string]any)["listed"] = false
	entry(m)["public"].(map[string]any)["titles"] = map[string]any{"en": "Board room"}
	if code, ans := r.publish(m); code != 200 {
		t.Fatalf("publish: %v", ans)
	}
	b := r.browser()
	if _, page := b.get("/en/access"); strings.Contains(page, "Board room") || !strings.Contains(page, "I have an invitation code") {
		t.Fatalf("the choice shows an unlisted entry or lacks the code way in: %s", page)
	}
	_, wrong := b.form("/en/start", url.Values{"address": {"a@example.org"}, "route": {"INVITE-WRONG"}})
	_, right := b.form("/en/start", url.Values{"address": {"b@example.org"}, "route": {"INVITE-2026-77"}})
	if strings.ReplaceAll(wrong, "a@example.org", "X") != strings.ReplaceAll(right, "b@example.org", "X") || len(r.mail.sent) != 1 || r.mail.sent[0].to != "b@example.org" {
		t.Fatalf("a wrong code must look the same and send nothing: mails %+v", r.mail.sent)
	}
	c := codeRe.FindStringSubmatch(r.mail.sent[0].body)[1]
	b.form("/en/confirm", url.Values{"code": {c}})
	got := openAll(t, r, r.home, "home-a", r.enc)
	if len(got) != 1 || got[0]["entry"] != entryID(r) {
		t.Fatalf("the code reached: %v", got)
	}
	open := r.manifest("open")
	entry(open)["public"].(map[string]any)["listed"] = false
	if code, ans := r.publish(open); code != 400 || ans["refusal"] != "bad_fields" {
		t.Fatalf("an unlisted entry without codes is unreachable and refused: %v", ans)
	}
}

func TestLogosOnlyAsApprovedRasterImagesFromTheLobby(t *testing.T) {
	r := newRig(t)
	m := r.manifest("open")
	entry(m)["public"].(map[string]any)["logo"] = map[string]any{"type": "image/png",
		"data": base64.StdEncoding.EncodeToString(tinyPNG)}
	if code, ans := r.publish(m); code != 400 || ans["refusal"] != "logo_not_approved" {
		t.Fatalf("an unapproved logo: %v", ans)
	}
	approve(r, tinyPNG)
	m = r.manifest("open")
	entry(m)["public"].(map[string]any)["logo"] = map[string]any{"type": "image/png",
		"data": base64.StdEncoding.EncodeToString(tinyPNG)}
	if code, ans := r.publish(m); code != 200 {
		t.Fatalf("an approved logo: %v", ans)
	}
	sha := hex.EncodeToString(sha256Of(tinyPNG))
	b := r.browser()
	_, page := b.get("/en/access")
	if !strings.Contains(page, `src="/static/logo/`+sha+`"`) || !strings.Contains(page, "Acme Logistics") {
		t.Fatalf("the entry shows no logo or organisation: %s", page)
	}
	resp, err := b.c.Get(r.pub.URL + "/static/logo/" + sha)
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("logo served: %v %v", err, resp)
	}
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	approve(r, svg)
	m = r.manifest("open")
	entry(m)["public"].(map[string]any)["logo"] = map[string]any{"type": "image/png",
		"data": base64.StdEncoding.EncodeToString(svg)}
	if code, ans := r.publish(m); code != 400 || ans["refusal"] != "bad_logo" {
		t.Fatalf("an SVG as a logo, even approved: %v", ans)
	}
}

func TestTheStatusSaysWhoActsNextInThePagesLanguage(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})[0]
	st := r.signed(StatusFormat, "/home/status", map[string]any{"ref": ref, "serial": int64(1), "state": "needs_evidence",
		"who": "sponsor", "text": map[string]any{"en": "Your contact confirms your visit.", "nl": "Uw contactpersoon bevestigt uw bezoek."},
		"next_deadline": "", "keep_until": stamp(r.clock.Add(30 * 24 * time.Hour))})
	if code, ans := r.post("/home/status", st); code != 200 {
		t.Fatalf("status: %v", ans)
	}
	_, nl := b.form("/nl/status", url.Values{"ref": {ref}})
	if !strings.Contains(nl, "Uw contactpersoon bij de organisatie") || !strings.Contains(nl, "Uw contactpersoon bevestigt") ||
		strings.Contains(nl, "Your contact confirms") {
		t.Fatalf("nl status: %s", nl)
	}
	_, fr := b.form("/fr/status", url.Values{"ref": {ref}})
	if !strings.Contains(fr, "Votre contact dans l") || !strings.Contains(fr, "Your contact confirms") {
		t.Fatalf("fr status falls back to English text: %s", fr)
	}
	bad := r.signed(StatusFormat, "/home/status", map[string]any{"ref": ref, "serial": int64(2), "state": "approved",
		"who": "the janitor", "text": map[string]any{}, "next_deadline": "", "keep_until": stamp(r.clock.Add(time.Hour))})
	if code, ans := r.post("/home/status", bad); code != 400 || ans["refusal"] != "bad_fields" {
		t.Fatalf("an unknown actor: %v", ans)
	}
}

// Found in Chrome on 2026-11-28: with Referrer-Policy no-referrer the browser sent "Origin: null" on every form post
// and the origin check refused them all. A real browser's same-origin post passes; cross-site still does not.
func TestFormPostsAsRealBrowsersSendThem(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	post := func(origin, site string) int {
		form := url.Values{"entry": {entryID(r)}}
		req, _ := http.NewRequest("POST", r.pub.URL+"/en/access", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		resp, err := b.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		origin, site string
		want         int
	}{
		{"https://lobby.example.org", "same-origin", 200},
		{"null", "same-origin", 200},
		{"", "", 200},
		{"null", "", 400},
		{"null", "cross-site", 400},
		{"https://evil.example", "", 400},
		{"https://lobby.example.org", "cross-site", 400},
	} {
		if got := post(c.origin, c.site); got != c.want {
			t.Errorf("Origin %q, Sec-Fetch-Site %q: %d, want %d", c.origin, c.site, got, c.want)
		}
	}
	resp, _ := b.c.Get(r.pub.URL + "/en/status")
	if rp := resp.Header.Get("Referrer-Policy"); rp != "same-origin" {
		t.Errorf("Referrer-Policy %q", rp)
	}
}

// Decision 0036 L2/L4: rate counters are keyed by an HMAC under a day key and live only as long as it does.
func TestRateCountersLiveTwoDaysAtMost(t *testing.T) {
	r := newRig(t)
	l := r.l
	*r.clock = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if !l.count(3, "day", "addr", "a@example.org") {
			t.Fatalf("count %d refused under the limit", i)
		}
	}
	if l.count(3, "day", "addr", "a@example.org") {
		t.Fatal("the fourth count passed a limit of three")
	}
	*r.clock = r.clock.Add(24 * time.Hour)
	if !l.count(3, "day", "addr", "a@example.org") {
		t.Fatal("a new day starts a new count")
	}
	*r.clock = r.clock.Add(48 * time.Hour)
	l.count(3, "day", "addr", "b@example.org")
	if len(l.counts) != 1 {
		t.Fatalf("counters of days before yesterday are kept: %d days", len(l.counts))
	}
	for k := range l.counts[r.clock.Format("2006-01-02")] {
		if strings.Contains(k, "example") {
			t.Fatal("a counter names an address")
		}
	}
}
