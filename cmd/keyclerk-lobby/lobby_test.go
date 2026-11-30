// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"keyclerk.invalid/kccanon"
)

type sentMail struct{ to, subject, body string }

type fakeMailer struct{ sent []sentMail }

func (f *fakeMailer) Send(to, subject, body string) error {
	f.sent = append(f.sent, sentMail{to, subject, body})
	return nil
}

type rig struct {
	t        *testing.T
	l        *Lobby
	mail     *fakeMailer
	home     ed25519.PrivateKey
	enc      *ecdh.PrivateKey
	clock    *time.Time
	pub, hom *httptest.Server
	serial   int64
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".persistent"), nil, 0o600)
	store, _ := OpenStore(dir, false)
	clock := now
	r := &rig{t: t, mail: &fakeMailer{}, home: ed25519.NewKeyFromSeed(bytesOf(1)), clock: &clock}
	r.enc, _ = ecdh.X25519().NewPrivateKey(bytesOf(7))
	lobbyKey := ed25519.NewKeyFromSeed(bytesOf(2))
	l, err := NewLobby(lobbyKey, []Home{{ID: "home-a", KeyHex: kccanon.PublicHex(r.home)}}, "lobby.example.org",
		"https://lobby.example.org", []byte("routing"), store, r.mail, defaultBudgets, func() time.Time { return *r.clock })
	if err != nil {
		t.Fatal(err)
	}
	r.l = l
	r.pub = httptest.NewTLSServer(l.Public(ClientSource{}))
	r.hom = httptest.NewServer(l.Homes())
	t.Cleanup(func() { r.pub.Close(); r.hom.Close() })
	return r
}

func (r *rig) manifest(routing string, values ...any) map[string]any {
	r.serial++
	_, _, m := fixture(r.t)
	m["serial"] = r.serial
	m["lobby"] = r.l.keyID
	m["at"] = stamp(*r.clock)
	entry(m)["routing"] = map[string]any{"kind": routing, "values": append([]any{}, values...)}
	return m
}

func (r *rig) post(path string, body map[string]any) (int, map[string]any) {
	r.t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(r.hom.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (r *rig) publish(m map[string]any) (int, map[string]any) {
	s, _ := kccanon.Seal(r.home, m, ManifestFormat)
	return r.post("/home/manifest", s)
}

var nonceN int

func (r *rig) signed(format, path string, extra map[string]any) map[string]any {
	nonceN++
	body := map[string]any{"home": "home-a", "lobby": r.l.keyID, "method": "POST", "path": path,
		"nonce": fmt.Sprintf("%032x", nonceN), "at": stamp(*r.clock)}
	for k, v := range extra {
		body[k] = v
	}
	s, _ := kccanon.Seal(r.home, body, format)
	return s
}

// opened checks a signed answer with the pinned lobby key, as a home does.
func (r *rig) opened(ans map[string]any) map[string]any {
	r.t.Helper()
	obj, err := kccanon.Unseal(ans, kccanon.PublicHex(r.l.key), AnswerFormat)
	if err != nil {
		r.t.Fatalf("answer: %v (%v)", err, ans)
	}
	return obj
}

type browser struct {
	t *testing.T
	c *http.Client
	r *rig
}

func (r *rig) browser() *browser {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: r.pub.Client().Transport, Jar: jar} // its own jar: Client() is shared
	return &browser{t: r.t, c: c, r: r}
}

// lp maps the tests' short paths onto the English pages: "/" is the access page, every other path gets /en.
func lp(path string) string {
	switch {
	case path == "/":
		return "/en/access"
	case len(path) > 3 && path[3] == '/' && langs[path[1:3]]:
		return path
	}
	return "/en" + path
}

func (b *browser) form(path string, v url.Values) (int, string) {
	path = lp(path)
	b.t.Helper()
	if v == nil && path == "/en/access" {
		resp, err := b.c.Get(b.r.pub.URL + path)
		if err != nil {
			b.t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.String()
	}
	resp, err := b.c.PostForm(b.r.pub.URL+path, v)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.String()
}

func (b *browser) get(path string) (int, string) {
	path = lp(path)
	resp, err := b.c.Get(b.r.pub.URL + path)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.String()
}

var codeRe = regexp.MustCompile(`code is (\d{4} \d{4})`)
var linkRe = regexp.MustCompile(`https://lobby\.example\.org(/[a-z]{2}/l/[A-Za-z0-9_-]+)`)

func entryID(r *rig) string { return kccanon.KeyID(kccanon.PublicHex(r.home)) + "/visitors" }

func TestCodeFlowEndToEnd(t *testing.T) {
	r := newRig(t)
	if code, ans := r.publish(r.manifest("open")); code != 200 || r.opened(ans)["manifest_serial"] != int64(1) {
		t.Fatalf("publish: %d %v", code, ans)
	}
	b := r.browser()
	if code, page := b.form("/", nil); code != 200 || !strings.Contains(page, "Visitors") || strings.Contains(page, "Partner NV") {
		t.Fatalf("start page: %d", code)
	}
	code, page := b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"Zoe@Example.ORG"}, "f_name": {"Zoe"}})
	if code != 200 || !strings.Contains(page, "If this is in order") || len(r.mail.sent) != 1 {
		t.Fatalf("start: %d %s", code, page)
	}
	if r.mail.sent[0].to != "Zoe@example.org" || r.mail.sent[0].subject != "Your code" {
		t.Fatalf("mail: %+v", r.mail.sent[0])
	}
	if code, _ := b.form("/confirm", url.Values{"code": {"00000000"}}); code != 400 {
		t.Fatalf("a wrong code: %d", code)
	}
	c := codeRe.FindStringSubmatch(r.mail.sent[0].body)[1]
	code, page = b.form("/confirm", url.Values{"code": {c}})
	if code != 200 || !strings.Contains(page, "Your reference") {
		t.Fatalf("confirm: %d %s", code, page)
	}

	// the home fetches, checks the lobby's signature, opens the envelope and the attestation
	code, ans := r.post("/home/fetch", r.signed(FetchFormat, "/home/fetch", map[string]any{"after": int64(0), "limit": int64(10)}))
	if code != 200 {
		t.Fatalf("fetch: %d %v", code, ans)
	}
	got := r.opened(ans)
	items := got["items"].([]any)
	if len(items) != 1 || got["last"] != int64(1) || got["manifest_serial"] != int64(1) {
		t.Fatalf("fetch answer: %v", got)
	}
	it := items[0].(map[string]any)
	plain, err := kccanon.Decrypt(r.enc.Bytes(), it["envelope"].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	inner, err := kccanon.Object(plain)
	if err != nil {
		t.Fatalf("the plaintext is canonical: %v", err)
	}
	att, err := kccanon.Unseal(inner["attestation"], kccanon.PublicHex(r.l.key), AttestFormat)
	if err != nil {
		t.Fatal(err)
	}
	if att["address"] != "Zoe@example.org" || att["home"] != "home-a" || att["sequence"] != int64(1) ||
		att["method"] != "code" || att["reference"] != it["ref"] || inner["fields"].(map[string]any)["name"] != "Zoe" {
		t.Fatalf("attestation: %v", att)
	}
	if it["envelope"].(map[string]any)["context"] != "kc-lobby-request-v1|"+att["reference"].(string) {
		t.Fatal("the context binds the reference")
	}

	// acknowledge; a replayed fetch is refused; after the grace the ciphertext is gone
	code, ans = r.post("/home/ack", r.signed(AckFormat, "/home/ack", map[string]any{"items": []any{
		map[string]any{"digest": it["digest"], "outcome": "opened"}}}))
	if code != 200 || len(r.opened(ans)["acked"].([]any)) != 1 {
		t.Fatalf("ack: %d %v", code, ans)
	}
	f := r.signed(FetchFormat, "/home/fetch", map[string]any{"after": int64(0), "limit": int64(10)})
	r.post("/home/fetch", f)
	if code, ans := r.post("/home/fetch", f); code != 400 || ans["refusal"] != "replay" {
		t.Fatalf("replay: %d %v", code, ans)
	}
	*r.clock = r.clock.Add(25 * time.Hour)
	r.post("/home/fetch", r.signed(FetchFormat, "/home/fetch", map[string]any{"after": int64(0), "limit": int64(10)}))
	if q := r.l.state.Homes["home-a"].Queue; len(q) != 0 {
		t.Fatalf("ciphertext kept past the grace: %d", len(q))
	}
}

// Point 44: the mailed link completes in any browser, but only by the POST from its page; a GET (a mail scanner, a
// preview) consumes nothing, the page shows the whole request first, and "This was not me" drops it.
func TestTheLinkCompletesInAnyBrowserOnlyByItsButton(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}, "f_name": {"Zoe Peeters"}})
	link := linkRe.FindStringSubmatch(r.mail.sent[0].body)[1]

	scanner := r.browser() // a mail scanner, or the phone's mail app: another browser
	code, page := scanner.get(link)
	if code != 200 || !strings.Contains(page, `<button>Confirm my request</button>`) ||
		!strings.Contains(page, "zoe@example.org") || !strings.Contains(page, "Zoe Peeters") {
		t.Fatalf("the link page shows the whole request: %d %s", code, page)
	}
	if len(r.l.state.Homes["home-a"].Queue) != 0 {
		t.Fatal("a GET queued a request")
	}
	if code, page := scanner.form(link, nil); code != 200 || !strings.Contains(page, "Your reference") {
		t.Fatalf("a POST from another browser completes: %d %s", code, page)
	}
	if code, _ := b.form(link, nil); code != 400 {
		t.Fatal("a link works once")
	}
	if len(r.l.state.Homes["home-a"].Queue) != 1 {
		t.Fatal("one request queued")
	}

	// "This was not me": the pending request is dropped and nothing reaches the home
	b2 := r.browser()
	b2.form("/", nil)
	b2.form("/start", url.Values{"entry": {entryID(r)}, "address": {"other@example.org"}})
	link2 := linkRe.FindStringSubmatch(r.mail.sent[1].body)[1]
	if code, page := r.browser().form(link2+"/not-me", nil); code != 200 || !strings.Contains(page, "Request cancelled") {
		t.Fatalf("not me: %d %s", code, page)
	}
	if code, _ := r.browser().get(link2); code != 404 {
		t.Fatal("a cancelled link still shows its request")
	}
	if len(r.l.state.Homes["home-a"].Queue) != 1 {
		t.Fatal("a cancelled request reached the home")
	}
}

func TestRoutingIsNeverServedAndAWrongCodeLooksTheSame(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("organisation", "Partner NV"))
	b := r.browser()
	if _, page := b.form("/", nil); strings.Contains(page, "Partner NV") {
		t.Fatal("routing served")
	}
	_, wrong := b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"a@example.org"}, "route": {"Other BV"}})
	_, right := b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"b@example.org"}, "route": {"Partner NV"}})
	// the page repeats the address typed, whatever happened next; apart from that it is the same
	if strings.ReplaceAll(wrong, "a@example.org", "X") != strings.ReplaceAll(right, "b@example.org", "X") {
		t.Fatal("a wrong routing value gives a different page")
	}
	if len(r.mail.sent) != 1 || r.mail.sent[0].to != "b@example.org" {
		t.Fatalf("mails: %+v", r.mail.sent)
	}
	if strings.Contains(string(mustJSON(r.l.state)), "Partner") {
		t.Fatal("a routing value in the stored state")
	}
}

func TestAnAddressGetsAFewMailsADayAndTheNetworkIsCapped(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	for i := 0; i < 5; i++ {
		b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"victim@example.org"}})
	}
	if len(r.mail.sent) != defaultBudgets.AddressPerDay {
		t.Fatalf("mails to one address: %d", len(r.mail.sent))
	}
	for i := 0; i < defaultBudgets.NetworkPerHr-5; i++ { // the five above count too
		b.form("/start", url.Values{"entry": {entryID(r)}, "address": {fmt.Sprintf("u%d@example.org", i)}})
	}
	if code, _ := b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"late@example.org"}}); code != 429 {
		t.Fatalf("the network cap: %d", code)
	}
}

func TestAConflictingHomeIsRefusedWithoutNamingTheOther(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("organisation", "Partner NV"))
	other := ed25519.NewKeyFromSeed(bytesOf(3))
	r.l.verifier.Homes[kccanon.PublicHex(other)] = Home{ID: "home-b", KeyHex: kccanon.PublicHex(other)}
	m := r.manifest("organisation", "Partner NV")
	m["home"], m["serial"] = "home-b", int64(1)
	s, _ := kccanon.Seal(other, m, ManifestFormat)
	code, ans := r.post("/home/manifest", s)
	if code != 400 || ans["refusal"] != "conflict" || strings.Contains(fmt.Sprint(ans), "home-a") {
		t.Fatalf("conflict: %d %v", code, ans)
	}
}

func TestSignedCallsAreBoundToPathAndTime(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	if code, ans := r.post("/home/fetch", r.signed(FetchFormat, "/home/ack", map[string]any{"after": int64(0),
		"limit": int64(1)})); code != 400 || ans["refusal"] != "wrong_path" {
		t.Fatalf("path: %v", ans)
	}
	old := r.signed(FetchFormat, "/home/fetch", map[string]any{"after": int64(0), "limit": int64(1)})
	*r.clock = r.clock.Add(6 * time.Minute)
	if code, ans := r.post("/home/fetch", old); code != 400 || ans["refusal"] != "not_fresh" {
		t.Fatalf("time: %v", ans)
	}
	// a clock set back does not reopen old windows: the lobby keeps the newest home time it accepted
	*r.clock = now.Add(-time.Hour)
	if !r.l.now().Equal(now) {
		t.Fatalf("time floor: %v", r.l.now())
	}
}

func TestClientNetworkFromTrustedProxiesOnly(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 2001:db8::1, 10.0.0.4")
	if got := (ClientSource{}).network(req); got != "10.0.0.5" {
		t.Fatalf("peer by default: %s", got)
	}
	src := ClientSource{Header: "X-Forwarded-For", Proxies: []netipPrefix{mustPrefix("10.0.0.0/8")}}
	if got := src.network(req); got != "2001:db8::/64" {
		t.Fatalf("rightmost untrusted hop as /64: %s", got)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

type netipPrefix = netip.Prefix

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
