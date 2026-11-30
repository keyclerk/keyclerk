// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"keyclerk.invalid/kccanon"
)

var refInPage = regexp.MustCompile(`class="ref">(r-[0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4})<`)

// confirmed runs a start form and the code, and returns the references the page shows.
func confirmed(t *testing.T, r *rig, b *browser, path string, v url.Values) []string {
	t.Helper()
	n := len(r.mail.sent)
	if code, page := b.form(path, v); code != 200 || len(r.mail.sent) != n+1 {
		t.Fatalf("%s: %d mails=%d %s", path, code, len(r.mail.sent)-n, page)
	}
	c := codeRe.FindStringSubmatch(r.mail.sent[n].body)[1]
	code, page := b.form("/confirm", url.Values{"code": {c}})
	if code != 200 {
		t.Fatalf("confirm: %d %s", code, page)
	}
	var refs []string
	for _, m := range refInPage.FindAllStringSubmatch(page, -1) {
		refs = append(refs, strings.ReplaceAll(m[1], " ", ""))
	}
	return refs
}

// openAll fetches a home's queue and opens every request with its key, checking the lobby's attestation.
func openAll(t *testing.T, r *rig, home ed25519.PrivateKey, homeID string, enc *ecdh.PrivateKey) []map[string]any {
	t.Helper()
	nonceN++
	body := map[string]any{"home": homeID, "lobby": r.l.keyID, "method": "POST", "path": "/home/fetch",
		"nonce": hex.EncodeToString([]byte{byte(nonceN), byte(nonceN >> 8)}) + strings.Repeat("0", 28),
		"at":    stamp(*r.clock), "after": int64(0), "limit": int64(50)}
	s, _ := kccanon.Seal(home, body, FetchFormat)
	code, ans := r.post("/home/fetch", s)
	if code != 200 {
		t.Fatalf("fetch %s: %v", homeID, ans)
	}
	var out []map[string]any
	for _, x := range r.opened(ans)["items"].([]any) {
		it := x.(map[string]any)
		plain, err := kccanon.Decrypt(enc.Bytes(), it["envelope"].(map[string]any))
		if err != nil {
			t.Fatal(err)
		}
		inner, _ := kccanon.Object(plain)
		att, err := kccanon.Unseal(inner["attestation"], kccanon.PublicHex(r.l.key), AttestFormat)
		if err != nil {
			t.Fatal(err)
		}
		att["fields"] = inner["fields"]
		out = append(out, att)
	}
	return out
}

// secondHome registers home-b with its own keys and an open entry.
func secondHome(t *testing.T, r *rig) (ed25519.PrivateKey, *ecdh.PrivateKey, string) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytesOf(4))
	enc, _ := ecdh.X25519().NewPrivateKey(bytesOf(8))
	raw := enc.PublicKey().Bytes()
	sum := sha256.Sum256(raw)
	r.l.verifier.Homes[kccanon.PublicHex(key)] = Home{ID: "home-b", KeyHex: kccanon.PublicHex(key)}
	m := r.manifest("open")
	m["home"], m["serial"] = "home-b", int64(1)
	m["enc_key"], m["enc_key_id"] = base64.RawURLEncoding.EncodeToString(raw), hex.EncodeToString(sum[:])[:16]
	entry(m)["public"].(map[string]any)["titles"] = map[string]any{"en": "Contractors"}
	s, _ := kccanon.Seal(key, m, ManifestFormat)
	if code, ans := r.post("/home/manifest", s); code != 200 {
		t.Fatalf("home-b: %v", ans)
	}
	return key, enc, kccanon.KeyID(kccanon.PublicHex(key)) + "/visitors"
}

func TestAPartnerReportIsSealedSeparatelyToEachHome(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	keyB, encB, entryB := secondHome(t, r)
	b := r.browser()
	b.form("/partner", nil)
	refs := confirmed(t, r, b, "/start/partner_report", url.Values{"entry": {entryID(r), entryB},
		"address": {"coordinator@partner.example"}, "f_organisation": {"Partner NV"}, "f_report": {"Zoe left on 27 November."}})
	if len(refs) != 2 || refs[0] == refs[1] {
		t.Fatalf("references: %v", refs)
	}
	a := openAll(t, r, r.home, "home-a", r.enc)
	bb := openAll(t, r, keyB, "home-b", encB)
	if len(a) != 1 || len(bb) != 1 {
		t.Fatalf("copies: %d %d", len(a), len(bb))
	}
	if a[0]["home"] != "home-a" || bb[0]["home"] != "home-b" || a[0]["reference"] == bb[0]["reference"] ||
		a[0]["kind"] != KindPartnerReport || a[0]["fields"].(map[string]any)["report"] != "Zoe left on 27 November." {
		t.Fatalf("copies share or misname: %v %v", a[0], bb[0])
	}
	for _, v := range a[0] {
		if s, ok := v.(string); ok && strings.Contains(s, "home-b") {
			t.Fatal("home-a's copy names home-b")
		}
	}
}

func TestADataProtectionRequestGoesToThePickedEntrysHome(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("organisation", "Partner NV")) // routed entries take data-protection requests without a code
	b := r.browser()
	b.form("/privacy", nil)
	refs := confirmed(t, r, b, "/start/data_protection", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"},
		"f_right": {"erasure"}, "f_details": {"Please erase my visitor record."}})
	got := openAll(t, r, r.home, "home-a", r.enc)
	if len(refs) != 1 || len(got) != 1 || got[0]["kind"] != KindDataProtection || got[0]["address"] != "zoe@example.org" ||
		got[0]["fields"].(map[string]any)["right"] != "erasure" {
		t.Fatalf("%v %v", refs, got)
	}
	if code, _ := b.form("/start/data_protection", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"},
		"f_right": {"everything"}}); code != 400 {
		t.Fatal("an unknown right accepted")
	}
}

func TestStatusIsTheHomesWordAndAWithdrawalReachesTheHome(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})[0]

	_, unknown := b.form("/status", url.Values{"ref": {"r-0000000000000000"}})
	_, before := b.form("/status", url.Values{"ref": {ref}})
	// point 49: a reference is a 64-bit secret only its requester holds; the page shows what is known of it
	if !strings.Contains(unknown, "We cannot find a request") || !strings.Contains(before, "You sent the request") ||
		!strings.Contains(before, "Waiting for Acme Logistics to pick it up") {
		t.Fatalf("status pages: unknown=%v known=%v", strings.Contains(unknown, "cannot find"), before)
	}
	keep := stamp(r.clock.Add(30 * 24 * time.Hour))
	st := r.signed(StatusFormat, "/home/status", map[string]any{"ref": ref, "serial": int64(1), "state": "needs_evidence",
		"who": "you", "text": map[string]any{"en": "Upload your contract at the broker.",
			"nl": "Laad uw contract op bij de broker."}, "next_deadline": stamp(r.clock.Add(7 * 24 * time.Hour)), "keep_until": keep})
	if code, ans := r.post("/home/status", st); code != 200 || r.opened(ans)["serial"] != int64(1) {
		t.Fatalf("status: %v", ans)
	}
	if code, ans := r.post("/home/status", r.signed(StatusFormat, "/home/status", map[string]any{"ref": ref, "serial": int64(1),
		"state": "approved", "who": "", "text": map[string]any{}, "next_deadline": "", "keep_until": keep})); code != 400 || ans["refusal"] != "stale" {
		t.Fatalf("a repeated serial: %v", ans)
	}
	if code, ans := r.post("/home/status", r.signed(StatusFormat, "/home/status", map[string]any{"ref": "r-0000000000000000",
		"serial": int64(1), "state": "approved", "who": "", "text": map[string]any{}, "next_deadline": "", "keep_until": keep})); code != 400 ||
		ans["refusal"] != "unknown_ref" {
		t.Fatalf("a reference the home never received: %v", ans)
	}
	if _, page := b.form("/status", url.Values{"ref": {ref}}); !strings.Contains(page, "Waiting for something from you") ||
		!strings.Contains(page, "Upload your contract") {
		t.Fatalf("status page: %s", page)
	}

	// withdraw: the uniform answer for an unknown reference sends nothing; a known one is sealed to its home
	n := len(r.mail.sent)
	b.form("/start/withdraw", url.Values{"ref": {"r-0000000000000000"}, "address": {"zoe@example.org"}})
	if len(r.mail.sent) != n {
		t.Fatal("a withdrawal of an unknown reference sent a mail")
	}
	// #27: another address that holds the reference gets the same answer and no mail; only zoe's address withdraws
	b.form("/start/withdraw", url.Values{"ref": {ref}, "address": {"mallory@example.net"}})
	if len(r.mail.sent) != n {
		t.Fatal("a withdrawal from another address sent a code")
	}
	if !r.l.addrMatches(ref, "Zoe@Example.org") || r.l.addrMatches(ref, "mallory@example.net") {
		t.Fatal("the address tag does not tell zoe from mallory (case-folded)")
	}
	confirmed(t, r, b, "/start/withdraw", url.Values{"ref": {ref}, "address": {"zoe@example.org"}})
	var w map[string]any
	for _, a := range openAll(t, r, r.home, "home-a", r.enc) {
		if a["kind"] == KindWithdraw {
			w = a
		}
	}
	if w == nil || w["fields"].(map[string]any)["reference"] != ref || w["address"] != "zoe@example.org" || w["entry"] != "" {
		t.Fatalf("withdrawal: %v", w)
	}

	// statuses go after keep_until
	*r.clock = r.clock.Add(31 * 24 * time.Hour)
	if _, page := b.form("/status", url.Values{"ref": {ref}}); strings.Contains(page, "Waiting for something from you") {
		t.Fatal("a status kept past keep_until")
	}
}

// A mail app opens the link as a cross-site navigation: the browser sends no SameSite=Strict cookie on that GET, and
// sends it on the same-site POST from the page's button. The GET must not mint a cookie (it would replace the
// requester's session) and must show the button; the POST completes.
func TestTheMailedLinkWorksAsRealBrowsersSendCookies(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})
	link := linkRe.FindStringSubmatch(r.mail.sent[0].body)[1]

	resp, err := r.pub.Client().Get(r.pub.URL + link) // no cookie, as from a mail app
	if err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	io.Copy(&buf, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(buf.String(), "<button>Confirm my request</button>") {
		t.Fatalf("link page without cookie: %d %s", resp.StatusCode, buf.String())
	}
	if len(resp.Cookies()) != 0 {
		t.Fatal("the link page set a cookie")
	}
	if code, page := b.form(link, nil); code != 200 || !strings.Contains(page, "Your reference") {
		t.Fatalf("POST with the session: %d %s", code, page)
	}
}

func TestReferencesAreAcceptedAsPeopleCopyThem(t *testing.T) {
	for in, want := range map[string]string{"r-0123456789abcdef": "r-0123456789abcdef",
		" R-A123 4567 89AB CDEF ": "r-a123456789abcdef", "0123456789abcdef": "r-0123456789abcdef",
		"r-0123-4567-89ab-cdef": "r-0123456789abcdef"} {
		if got := normalRef(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// #27: once the address is proven (between the start and the code the tag can only be checked again), a withdrawal
// from another address is refused plainly; a reference made before the tag existed is left to its home (point 40).
func TestAWithdrawalNeedsTheRequestsOwnAddress(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})[0]
	if r.l.state.Refs[ref].AddrTag == "" || strings.Contains(r.l.state.Refs[ref].AddrTag, "zoe") {
		t.Fatalf("the reference carries no address tag, or the address itself: %q", r.l.state.Refs[ref].AddrTag)
	}
	// mallory starts while the tag is absent (as for an older reference), then the tag is back before the code
	tag := r.l.state.Refs[ref].AddrTag
	r.l.state.Refs[ref].AddrTag = ""
	n := len(r.mail.sent)
	if code, page := b.form("/start/withdraw", url.Values{"ref": {ref}, "address": {"mallory@example.net"}}); code != 200 ||
		len(r.mail.sent) != n+1 {
		t.Fatalf("an untagged reference: %d %s", code, page)
	}
	r.l.state.Refs[ref].AddrTag = tag
	c := codeRe.FindStringSubmatch(r.mail.sent[n].body)[1]
	code, page := b.form("/confirm", url.Values{"code": {c}})
	if code == 200 && strings.Contains(page, "Withdrawal sent") || !strings.Contains(page, "only the email address the request was sent from") {
		t.Fatalf("a withdrawal from another address went through: %d %s", code, page)
	}
	for _, a := range openAll(t, r, r.home, "home-a", r.enc) {
		if a["kind"] == KindWithdraw {
			t.Fatal("a refused withdrawal reached the home")
		}
	}
}

// Review L7: the address tag survives a rollover of the lobby's signing key: new tags are keyed with the routing
// key, and a tag made under the signing seed before the change is still accepted for its own address only.
func TestTheAddressTagSurvivesASigningKeyRollover(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	ref := confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})[0]
	if r.l.state.Refs[ref].AddrTag != r.l.addrTag(ref, "zoe@example.org") ||
		r.l.addrTag(ref, "zoe@example.org") == r.l.addrTagV1(ref, "zoe@example.org") {
		t.Fatal("a new reference is not tagged under the routing key")
	}
	r.l.state.Refs[ref].AddrTag = r.l.addrTagV1(ref, "zoe@example.org") // a reference made before the change
	if !r.l.addrMatches(ref, "ZOE@example.org") || r.l.addrMatches(ref, "mallory@example.net") {
		t.Fatal("an older tag must match its own address, and only that one")
	}
}
