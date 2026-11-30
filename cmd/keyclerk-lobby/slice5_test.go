// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestEveryLanguageHasTheSameKeys(t *testing.T) {
	keys := func(l string) []string {
		var out []string
		for k := range catalogue[l] {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	en := strings.Join(keys("en"), ",")
	for _, l := range []string{"nl", "fr"} {
		if got := strings.Join(keys(l), ","); got != en {
			missing := map[string]bool{}
			for _, k := range keys("en") {
				missing[k] = true
			}
			for _, k := range keys(l) {
				delete(missing, k)
			}
			t.Errorf("%s differs from en; missing: %v", l, missing)
		}
	}
	// every key a page or the code asks for exists in English
	for _, k := range []string{"refusal.wrong_code", "refusal.no_pending", "mail.code.body", "state.needs_evidence"} {
		if _, ok := catalogue["en"][k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
}

func TestTheBareAddressChoosesALanguageOnceAndPagesSayWhichOne(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	h := r.l.Public(ClientSource{})
	for accept, want := range map[string]string{"": "/en/", "nl-BE,nl;q=0.9,en;q=0.8": "/nl/", "fr-BE": "/fr/",
		"de-DE,de": "/en/"} {
		req := httptest.NewRequest("GET", "/", nil)
		if accept != "" {
			req.Header.Set("Accept-Language", accept)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%q: %d %s cookies=%d", accept, rec.Code, rec.Header().Get("Location"), len(rec.Result().Cookies()))
		}
	}
	for _, l := range langOrder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/"+l+"/", nil))
		body := rec.Body.String()
		if !strings.Contains(body, `<html lang="`+l+`">`) || !strings.Contains(body, T(l, "start.title")) {
			t.Errorf("%s: %s", l, body[:200])
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/de/", nil))
	if rec.Code != 404 {
		t.Error("an unknown language is served")
	}
}

var inlineStyle = regexp.MustCompile(`(?i)\sstyle=|<style|<script>|\son[a-z]+=`)

func TestNoInlineStyleOrScriptAndTheStylesheetLoads(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	for _, p := range []string{"/", "/status", "/privacy", "/partner"} {
		code, page := b.get(p)
		if code != 200 || inlineStyle.MatchString(page) || !strings.Contains(page, `href="/static/lobby.css"`) {
			t.Errorf("%s: %d inline=%v", p, code, inlineStyle.FindString(page))
		}
	}
	resp, err := b.c.Get(r.pub.URL + "/static/lobby.css")
	if err != nil || resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("stylesheet: %v %v", err, resp)
	}
	resp, _ = b.c.Get(r.pub.URL + "/en/status")
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'self'") ||
		strings.Contains(csp, "unsafe") {
		t.Errorf("CSP %q", csp)
	}
}

func TestADutchRequestGetsADutchMailAndSealsItsLanguage(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.get("/nl/access")
	code, page := b.form("/nl/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})
	if code != 200 || !strings.Contains(page, "Kijk in uw mailbox") {
		t.Fatalf("nl code page: %d %s", code, page)
	}
	m := r.mail.sent[0]
	if m.subject != "Uw code" || !strings.Contains(m.body, "Uw code is") || !strings.Contains(m.body, "/nl/l/") {
		t.Fatalf("nl mail: %+v", m)
	}
	c := codeRe.FindStringSubmatch(m.body)[1]
	b.form("/nl/confirm", url.Values{"code": {c}})
	got := openAll(t, r, r.home, "home-a", r.enc)
	if len(got) != 1 || got[0]["lang"] != "nl" {
		t.Fatalf("sealed language: %v", got)
	}
}

func TestMailMeThisReferenceWorksOnceAndOnlyFromItsPage(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})
	c := codeRe.FindStringSubmatch(r.mail.sent[0].body)[1]
	_, page := b.form("/confirm", url.Values{"code": {c}})
	keep := regexp.MustCompile(`name="keep" value="([^"]+)"`).FindStringSubmatch(page)
	ref := refInPage.FindStringSubmatch(page)
	if keep == nil || ref == nil {
		t.Fatalf("done page: %s", page)
	}
	if code, p := b.form("/mail-reference", url.Values{"keep": {keep[1]}}); code != 200 || !strings.Contains(p, "on its way") {
		t.Fatalf("mail reference: %d %s", code, p)
	}
	last := r.mail.sent[len(r.mail.sent)-1]
	if last.to != "zoe@example.org" || last.subject != "Your reference" ||
		!strings.Contains(last.body, strings.ReplaceAll(ref[1], " ", "")) {
		t.Fatalf("reference mail: %+v", last)
	}
	n := len(r.mail.sent)
	if code, _ := b.form("/mail-reference", url.Values{"keep": {keep[1]}}); code != 400 || len(r.mail.sent) != n {
		t.Fatal("the reference was mailed twice")
	}
	if code, _ := b.form("/mail-reference", url.Values{"keep": {"forged"}}); code != 400 || len(r.mail.sent) != n {
		t.Fatal("a forged keep id mailed something")
	}
}
