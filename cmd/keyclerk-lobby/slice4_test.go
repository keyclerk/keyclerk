// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"keyclerk.invalid/kccanon"
)

func TestRolloverAnnouncesTheNextKeyAndAcceptsIt(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	next := ed25519.NewKeyFromSeed(bytesOf(5))
	r.l.Rollover(next, nil)
	code, ans := r.post("/home/fetch", r.signed(FetchFormat, "/home/fetch", map[string]any{"after": int64(0), "limit": int64(1)}))
	if code != 200 || r.opened(ans)["next_lobby_key"] != kccanon.PublicHex(next) {
		t.Fatalf("no announcement: %v", ans)
	}
	m := r.manifest("open")
	m["lobby"] = kccanon.KeyID(kccanon.PublicHex(next)) // a home that already follows the next key
	if code, ans := r.publish(m); code != 200 {
		t.Fatalf("a manifest naming the next key: %v", ans)
	}
	m = r.manifest("open")
	m["lobby"] = "0000000000000000"
	if code, ans := r.publish(m); code != 400 || ans["refusal"] != "wrong_lobby" {
		t.Fatalf("an unknown lobby key: %v", ans)
	}
}

func TestMetricsCountWithoutNamingHomesAndHomesGetTheirOwnCounts(t *testing.T) {
	r := newRig(t)
	r.publish(r.manifest("open"))
	b := r.browser()
	b.form("/", nil)
	confirmed(t, r, b, "/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}})
	b.form("/confirm", url.Values{"code": {"00000000"}})
	rec := httptest.NewRecorder()
	r.l.metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	out := rec.Body.String()
	for _, want := range []string{"keyclerk_lobby_codes_sent_total 1", "keyclerk_lobby_requests_sealed_access_total 1",
		"keyclerk_lobby_refusals_no_pending_total 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "home-a") || strings.Contains(out, "visitors") {
		t.Fatal("a metric names a home or an entry")
	}
	_, ans := r.post("/home/fetch", r.signed(FetchFormat, "/home/fetch", map[string]any{"after": int64(0), "limit": int64(10)}))
	counts := r.opened(ans)["counts"].(map[string]any)
	if counts["waiting"] != int64(1) || counts["started_today"] != int64(1) {
		t.Fatalf("home counts: %v", counts)
	}
}

func solve(c string, bits int) string {
	for n := 0; ; n++ {
		s := fmt.Sprint(n)
		sum := sha256.Sum256([]byte(c + ":" + s))
		if leadingZeros(sum[:]) >= bits {
			return s
		}
	}
}

func TestProofOfWorkWhenTurnedOn(t *testing.T) {
	clock := now
	w := NewWork(8, func() time.Time { return clock })
	c := w.Challenge()
	if w.Check(c, "x") && leadingZeros(func() []byte { s := sha256.Sum256([]byte(c + ":x")); return s[:] }()) < 8 {
		t.Fatal("a nonce below the difficulty passed")
	}
	n := solve(c, 8)
	if !w.Check(c, n) {
		t.Fatal("a solved challenge refused")
	}
	if w.Check(c, n) {
		t.Fatal("a challenge spent twice")
	}
	c2 := w.Challenge()
	clock = clock.Add(11 * time.Minute)
	if w.Check(c2, solve(c2, 8)) {
		t.Fatal("an expired challenge accepted")
	}
	forged := c2[:len(c2)-2] + "AA"
	if w.Check(forged, solve(forged, 8)) {
		t.Fatal("a forged challenge accepted")
	}

	r := newRig(t)
	r.l.work = NewWork(8, func() time.Time { return *r.clock })
	r.publish(r.manifest("open"))
	b := r.browser()
	_, page := b.form("/", nil)
	if !strings.Contains(page, `data-pow="8"`) || !strings.Contains(page, `/pow.js`) {
		t.Fatal("the start page carries no challenge")
	}
	if code, _ := b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"}}); code != 400 ||
		len(r.mail.sent) != 0 {
		t.Fatal("a start without work accepted")
	}
	ch := r.l.work.Challenge()
	if code, page := b.form("/start", url.Values{"entry": {entryID(r)}, "address": {"zoe@example.org"},
		"pow_challenge": {ch}, "pow_nonce": {solve(ch, 8)}}); code != 200 || len(r.mail.sent) != 1 {
		t.Fatalf("a start with work: %d %s", code, page)
	}
}

func proxyHeader(cmd byte, fam byte, body []byte) []byte {
	h := append([]byte{}, proxySig...)
	h = append(h, 0x20|cmd, fam, 0, 0)
	binary.BigEndian.PutUint16(h[14:], uint16(len(body)))
	return append(h, body...)
}

func TestProxyV2(t *testing.T) {
	v4 := append(append(append([]byte{203, 0, 113, 9}, 10, 0, 0, 1), 0x1f, 0x90), 0, 80)
	a, err := readProxyV2(bytes.NewReader(proxyHeader(1, 0x11, v4)))
	if err != nil || a.(*net.TCPAddr).IP.String() != "203.0.113.9" {
		t.Fatalf("IPv4: %v %v", a, err)
	}
	v6 := make([]byte, 36)
	copy(v6, net.ParseIP("2001:db8::7"))
	a, err = readProxyV2(bytes.NewReader(proxyHeader(1, 0x21, v6)))
	if err != nil || a.(*net.TCPAddr).IP.String() != "2001:db8::7" {
		t.Fatalf("IPv6: %v %v", a, err)
	}
	if a, err := readProxyV2(bytes.NewReader(proxyHeader(0, 0x00, nil))); err != nil || a != nil {
		t.Fatalf("LOCAL: %v %v", a, err)
	}
	for name, raw := range map[string][]byte{"plain HTTP": []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"UDP": proxyHeader(1, 0x12, v4), "short": proxyHeader(1, 0x11, v4[:4])} {
		if _, err := readProxyV2(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}

	// through the listener: a trusted proxy's header sets the remote address; without one the connection is closed
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	pl := ProxyListener(ln, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	got := make(chan string, 2)
	go func() {
		for {
			c, err := pl.Accept()
			if err != nil {
				return
			}
			got <- c.RemoteAddr().String()
			c.Close()
		}
	}()
	c, _ := net.Dial("tcp", ln.Addr().String())
	c.Write(proxyHeader(1, 0x11, v4))
	if a := <-got; !strings.HasPrefix(a, "203.0.113.9:") {
		t.Fatalf("remote address %s", a)
	}
	c.Close()
	c, _ = net.Dial("tcp", ln.Addr().String())
	c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(c); err != nil { // a clean end or a reset both mean closed; only a timeout means open
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("no header: the connection stayed open")
		}
	}
	select {
	case a := <-got:
		t.Fatalf("a headerless connection from a trusted proxy was accepted as %s", a)
	default:
	}
	pl.Close()
}
