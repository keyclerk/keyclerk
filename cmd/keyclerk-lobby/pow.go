// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"net/http"
	"sync"
	"time"
)

// Work is the optional proof of work on the start forms (point 19, the maintainer's answer C4): off by default; a
// deployment that turns it on accepts that a browser without JavaScript cannot send a request. The page's own script
// (/pow.js, same origin) finds a nonce so that SHA-256(challenge ":" nonce) starts with Bits zero bits. No third party.
type Work struct {
	Bits int
	key  []byte
	mu   sync.Mutex
	used map[string]time.Time // challenges already spent, until they expire
	now  func() time.Time
}

const workTTL = 10 * time.Minute

func NewWork(bits int, now func() time.Time) *Work {
	return &Work{Bits: bits, key: randomToken(), used: map[string]time.Time{}, now: now}
}

// Challenge is a fresh, self-checking challenge: the time, 16 random bytes and an HMAC of both.
func (w *Work) Challenge() string {
	b := make([]byte, 24)
	binary.BigEndian.PutUint64(b, uint64(w.now().Unix()))
	copy(b[8:], randomToken()[:16])
	m := hmac.New(sha256.New, w.key)
	m.Write(b)
	return base64.RawURLEncoding.EncodeToString(append(b, m.Sum(nil)[:16]...))
}

// Check accepts a challenge once, within its lifetime, with a nonce that meets the difficulty.
func (w *Work) Check(challenge, nonce string) bool {
	if w == nil || w.Bits == 0 {
		return true
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(raw) != 40 || len(nonce) == 0 || len(nonce) > 32 {
		return false
	}
	m := hmac.New(sha256.New, w.key)
	m.Write(raw[:24])
	if !hmac.Equal(m.Sum(nil)[:16], raw[24:]) {
		return false
	}
	at := time.Unix(int64(binary.BigEndian.Uint64(raw[:8])), 0)
	now := w.now()
	if now.Sub(at) > workTTL || at.Sub(now) > time.Minute {
		return false
	}
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	if leadingZeros(sum[:]) < w.Bits {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for c, exp := range w.used {
		if now.After(exp) {
			delete(w.used, c)
		}
	}
	if _, spent := w.used[challenge]; spent {
		return false
	}
	w.used[challenge] = at.Add(workTTL)
	return true
}

func leadingZeros(b []byte) int {
	n := 0
	for _, x := range b {
		if x != 0 {
			return n + bits.LeadingZeros8(x)
		}
		n += 8
	}
	return n
}

// powScript fills the hidden pow_nonce of each start form before it is sent.
const powScript = `"use strict";
document.querySelectorAll("form[data-pow]").forEach(function (f) {
  f.addEventListener("submit", async function (e) {
    if (f.elements.pow_nonce.value) return;
    e.preventDefault();
    var c = f.elements.pow_challenge.value, bits = +f.dataset.pow, enc = new TextEncoder();
    var b = f.querySelector("button"); if (b) { b.disabled = true; b.textContent = "One moment"; }
    for (var n = 0; ; n++) {
      var h = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(c + ":" + n)));
      var z = 0;
      for (var i = 0; i < h.length; i++) { if (h[i] === 0) { z += 8; continue; } z += Math.clz32(h[i]) - 24; break; }
      if (z >= bits) { f.elements.pow_nonce.value = String(n); f.submit(); return; }
    }
  });
});
`

func powHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write([]byte(powScript))
}
