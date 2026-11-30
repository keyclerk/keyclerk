// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Two handlers, so a deployment can put them on separate listeners: Public for requesters (the DMZ's public host),
// Homes for the homes' signed calls (points 15, 17). Neither logs request bodies or URLs.

const sessionCookie = "__Host-kcl"

// ClientSource is where a requester's network comes from (point 19): the peer by default, a forwarded header only from
// configured proxies, taking the rightmost hop that is not one of them.
type ClientSource struct {
	Header  string         // "", "X-Forwarded-For" or "Forwarded"
	Proxies []netip.Prefix // trusted proxies; none by default
}

func (c ClientSource) network(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	if c.Header != "" && c.trusted(addr) {
		hops := forwardedHops(r, c.Header)
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(hops[i])
			if err != nil {
				break
			}
			addr = a
			if !c.trusted(a) {
				break
			}
		}
	}
	addr = addr.Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

func (c ClientSource) trusted(a netip.Addr) bool {
	for _, p := range c.Proxies {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

func forwardedHops(r *http.Request, header string) []string {
	var hops []string
	for _, v := range r.Header.Values(header) {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if header == "Forwarded" {
				for _, kv := range strings.Split(part, ";") {
					k, val, _ := strings.Cut(strings.TrimSpace(kv), "=")
					if strings.EqualFold(k, "for") {
						val = strings.Trim(val, `"`)
						val = strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
						if h, _, err := net.SplitHostPort(val); err == nil {
							val = h
						}
						hops = append(hops, val)
					}
				}
			} else {
				hops = append(hops, part)
			}
		}
	}
	return hops
}

func secure(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	// The link token is in a URL: it never leaves this origin (no Referer to the privacy notice or anywhere else).
	// Not no-referrer: with it browsers send "Origin: null" on form posts, and the origin check then refused every form.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Strict-Transport-Security", "max-age=31536000")
}

// sameOrigin refuses a cross-site form post; non-browser clients send neither header and are not a CSRF risk.
func sameOrigin(r *http.Request, base string) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" && site != "none" {
		return false
	}
	switch o := r.Header.Get("Origin"); {
	case o == "" || o == base:
		return true
	case o == "null": // a browser hiding the origin (a privacy setting, a sandbox): only with its own word for same-origin
		return site == "same-origin"
	}
	return false
}

// existingSession is the browser's session secret if it sent one, else nil; it never sets a cookie.
func existingSession(r *http.Request) []byte {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if b, err := base64.RawURLEncoding.Strict().DecodeString(c.Value); err == nil && len(b) == 32 {
			return b
		}
	}
	return nil
}

func (l *Lobby) session(w http.ResponseWriter, r *http.Request) []byte {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if b, err := base64.RawURLEncoding.Strict().DecodeString(c.Value); err == nil && len(b) == 32 {
			return b
		}
	}
	b := make([]byte, 32)
	rand.Read(b)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: base64.RawURLEncoding.EncodeToString(b), Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return b
}

func (l *Lobby) form(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if !sameOrigin(r, l.baseURL) || r.ParseForm() != nil {
		lg := r.PathValue("lang")
		if !langs[lg] {
			lg = "en"
		}
		l.page(w, 400, P{Lang: lg, Page: "message", Title: T(lg, "refusal.other"), Message: T(lg, "refusal.no_session")})
		return false
	}
	return true
}

func linkToken(r *http.Request) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(r.PathValue("token"))
	return b, err == nil && len(b) == 32
}

func (l *Lobby) refused(r *Refusal) int {
	l.metrics.Inc("refusals_" + r.Code)
	return status(r)
}

func status(r *Refusal) int {
	switch r.Code {
	case "busy":
		return 429
	case "store", "mail", "internal":
		return 503
	}
	return 400
}

// Homes serves the homes' signed calls: a sealed object in, a signed answer or a coded refusal out.
func (l *Lobby) Homes() http.Handler {
	mux := http.NewServeMux()
	call := func(f func(any) (map[string]any, *Refusal)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
			var sealed map[string]any
			if err == nil {
				dec := json.NewDecoder(strings.NewReader(string(body)))
				dec.UseNumber()
				err = dec.Decode(&sealed)
			}
			if err != nil {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"refusal": "malformed", "text": "a sealed JSON object is expected"})
				return
			}
			ans, rr := f(sealed)
			if rr != nil {
				l.metrics.Inc("home_refusals_" + rr.Code)
				w.WriteHeader(map[bool]int{true: 503, false: 400}[rr.Code == "store"])
				json.NewEncoder(w).Encode(map[string]string{"refusal": rr.Code, "text": rr.Text})
				return
			}
			json.NewEncoder(w).Encode(ans) // the sealed answer's fields are strings; the signed bytes are inside
		}
	}
	mux.HandleFunc("POST /home/manifest", call(l.ApplyManifest))
	mux.HandleFunc("POST /home/fetch", call(l.Fetch))
	mux.HandleFunc("POST /home/ack", call(l.Acknowledge))
	mux.HandleFunc("POST /home/status", call(l.PublishStatus))
	return mux
}

// normalRef accepts a reference as people copy it: capitals, spaces or hyphens between groups, with or without "r-".
func normalRef(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "r-")
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, s)
	return "r-" + s
}
