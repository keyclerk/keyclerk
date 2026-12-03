// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"time"

	"keyclerk.invalid/kccanon"
)

// The manifest a home signs for this lobby (decision 0036 point 28): every entry it offers, its encryption key, a
// serial that only rises, the lobby it is for and a time. Closed key sets everywhere (point 33).
const (
	ManifestFormat = "kc-lobby-manifest-v1"
	maxEntries     = 64
	maxSkew        = 5 * time.Minute
)

var (
	entryIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	hostRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	timeRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	routing   = map[string]bool{"open": true, "organisation": true, "package": true}
)

// Home is a registered home: its lobby signing key, installed by the lobby's operator from the home's signed
// registration (point 40).
type Home struct {
	ID            string
	KeyHex        string
	ApprovedLogos []string // SHA-256 (hex) of the logos the lobby's operator approved for this home (point 43)
}

// Logo is an approved raster logo a manifest delivered; the lobby serves it from its own origin.
type Logo struct {
	Type string `json:"type"`
	Data []byte `json:"data"`
}

// Entry is what the lobby keeps of one entry: the public part it shows, and its routing as keyed hashes it never shows.
type Entry struct {
	ID          string            // namespaced: <home key id>/<entry>
	Home        string            // the home's id
	Titles      map[string]string // language -> title
	Notice      string            // the privacy notice's URL
	BrokerHosts []string          // where activation happens (point 8); never the lobby's host
	WaitDays    int64             // the request deadline: the check's time plus this (point 31)
	Routing     string            // open, organisation or package
	RouteHashes []string          // HMAC of each routing value under the lobby's routing key; never served
	Org         map[string]string // the organisation's name per language (point 43)
	Listed      bool              // false: reached only through an invitation code, never listed nor counted
	Logo        string            // SHA-256 of the entry's logo, "" for none
	Contact     string            // a role mailbox or an https page for this entry, shown when an answer is late
	App         map[string]string // the application this entry gives access to, per language (point 50)
	Team        map[string]string // the application's owner team, per language
	SendsFrom   string            // the domain the home's own mail (the invitation) comes from, named in advance (0036 L3)
}

// Manifest is a verified manifest.
type Manifest struct {
	Home     string
	Serial   int64
	At       time.Time
	EncKey   string // base64url X25519, checked canonical and not of low order
	EncKeyID string
	Entries  []Entry
	Logos    map[string]Logo // by SHA-256
	Digest   string          // of the signed bytes: what the lobby says it applies (point 30)
}

// Verifier checks manifests against the registered homes, this lobby's key id and the highest serial accepted per home.
type Verifier struct {
	Homes       map[string]Home // by key hex
	LobbyKeyID  string          // the key this lobby signs with
	AlsoAccept  map[string]bool // during a key rollover: the next key's id, or the previous key's (point 34)
	LobbyHost   string
	RoutingKey  []byte // secret: routing values are kept only as HMACs under it
	Now         func() time.Time
	HighestSeen func(home string) int64
}

func (v *Verifier) homeOf(sealed any) (Home, *Refusal) {
	s, ok := sealed.(map[string]any)
	if !ok {
		return Home{}, refuse("malformed", "a sealed object is expected")
	}
	key, _ := s["key"].(string)
	h, ok := v.Homes[key]
	if !ok {
		return Home{}, refuse("unknown_signer", "signed by a key no registered home holds")
	}
	return h, nil
}

// Verify opens a sealed manifest and checks every rule of points 28, 30, 33 and 34; it changes nothing.
func (v *Verifier) Verify(sealed any) (Manifest, *Refusal) {
	h, r := v.homeOf(sealed)
	if r != nil {
		return Manifest{}, r
	}
	obj, err := kccanon.Unseal(sealed, h.KeyHex, ManifestFormat)
	if err != nil {
		return Manifest{}, refuse("bad_signature", "%v", err)
	}
	if !kccanon.KeysAre(obj, "format", "key_id", "home", "lobby", "serial", "at", "enc_key", "enc_key_id", "entries") {
		return Manifest{}, refuse("bad_fields", "a manifest has exactly format, key_id, home, lobby, serial, at, enc_key, enc_key_id and entries")
	}
	if obj["home"] != h.ID {
		return Manifest{}, refuse("wrong_home", "a manifest signed by %s names another home", h.ID)
	}
	if lid, _ := obj["lobby"].(string); lid != v.LobbyKeyID && !v.AlsoAccept[lid] {
		return Manifest{}, refuse("wrong_lobby", "this manifest is for another lobby")
	}
	serial, ok := obj["serial"].(int64)
	if !ok || serial < 1 {
		return Manifest{}, refuse("bad_fields", "serial is a whole number from 1")
	}
	if serial <= v.HighestSeen(h.ID) {
		return Manifest{}, refuse("stale", "serial %d is not above the %d already accepted", serial, v.HighestSeen(h.ID))
	}
	at, rr := parseTime(obj["at"])
	if rr != nil {
		return Manifest{}, rr
	}
	if d := v.Now().Sub(at); d > maxSkew || d < -maxSkew {
		return Manifest{}, refuse("not_fresh", "the manifest's time is more than 5 minutes from the lobby's")
	}
	encKey, _ := obj["enc_key"].(string)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encKey)
	if err != nil {
		return Manifest{}, refuse("bad_key", "enc_key is unpadded base64url")
	}
	if err := kccanon.CheckX25519Public(raw); err != nil {
		return Manifest{}, refuse("bad_key", "%v", err)
	}
	encKeyID := hex.EncodeToString(sha256Of(raw))[:16]
	if obj["enc_key_id"] != encKeyID {
		return Manifest{}, refuse("bad_key", "enc_key_id is not the key's")
	}
	list, ok := obj["entries"].([]any)
	if !ok || len(list) < 1 || len(list) > maxEntries {
		return Manifest{}, refuse("bad_fields", "entries is a list of 1 to %d", maxEntries)
	}
	m := Manifest{Home: h.ID, Serial: serial, At: at, EncKey: encKey, EncKeyID: encKeyID, Logos: map[string]Logo{}}
	seen := map[string]bool{}
	for _, x := range list {
		e, rr := v.entry(x, kccanon.KeyID(h.KeyHex), h, m.Logos)
		if rr != nil {
			return Manifest{}, rr
		}
		if seen[e.ID] {
			return Manifest{}, refuse("bad_fields", "entry %s twice", e.ID)
		}
		seen[e.ID] = true
		m.Entries = append(m.Entries, e)
	}
	bytes, _ := base64.StdEncoding.DecodeString(sealed.(map[string]any)["bytes"].(string))
	m.Digest = hex.EncodeToString(sha256Of(bytes))
	return m, nil
}

func (v *Verifier) entry(x any, homeKeyID string, h Home, logos map[string]Logo) (Entry, *Refusal) {
	home := h.ID
	e, ok := x.(map[string]any)
	if !ok || !kccanon.KeysAre(e, "id", "public", "routing") {
		return Entry{}, refuse("bad_fields", "an entry has exactly id, public and routing")
	}
	id, _ := e["id"].(string)
	if !entryIDRe.MatchString(id) {
		return Entry{}, refuse("bad_fields", "an entry id is 1 to 48 of a-z, 0-9 and -")
	}
	pub, ok := e["public"].(map[string]any)
	if !ok || !keysWithin(pub, []string{"titles", "notice", "broker_hosts", "wait_days", "organisation", "listed"}, "logo", "contact", "application", "team", "sends_from") {
		return Entry{}, refuse("bad_fields", "an entry's public part has titles, notice, broker_hosts, wait_days, "+
			"organisation and listed, and may have a logo")
	}
	out := Entry{ID: homeKeyID + "/" + id, Home: home, Titles: map[string]string{}}
	titles, ok := pub["titles"].(map[string]any)
	if !ok || len(titles) == 0 {
		return Entry{}, refuse("bad_fields", "titles is a map of language to text")
	}
	for lang, t := range titles {
		s, ok := t.(string)
		if !ok || len(lang) < 2 || len(lang) > 5 || len(s) < 1 || len(s) > 120 || !plainText(s) {
			return Entry{}, refuse("bad_fields", "a title is 1 to 120 characters of plain text")
		}
		out.Titles[lang] = s
	}
	out.Notice, _ = pub["notice"].(string)
	if len(out.Notice) > 300 || len(out.Notice) < 9 || out.Notice[:8] != "https://" {
		return Entry{}, refuse("bad_fields", "the privacy notice is an https URL")
	}
	hosts, ok := pub["broker_hosts"].([]any)
	if !ok || len(hosts) < 1 || len(hosts) > 4 {
		return Entry{}, refuse("bad_fields", "broker_hosts lists 1 to 4 hosts")
	}
	for _, x := range hosts {
		s, _ := x.(string)
		if !hostRe.MatchString(s) {
			return Entry{}, refuse("bad_fields", "a broker host is a lower-case DNS name")
		}
		if s == v.LobbyHost {
			return Entry{}, refuse("broker_is_lobby", "a broker host is never the lobby's own host (point 16)")
		}
		out.BrokerHosts = append(out.BrokerHosts, s)
	}
	wait, ok := pub["wait_days"].(int64)
	if !ok || wait < 1 || wait > 30 {
		return Entry{}, refuse("bad_fields", "wait_days is 1 to 30")
	}
	out.WaitDays = wait
	org, ok := pub["organisation"].(map[string]any)
	if !ok || len(org) == 0 {
		return Entry{}, refuse("bad_fields", "organisation is the organisation's name per language")
	}
	out.Org = map[string]string{}
	for lang, n := range org {
		s, ok := n.(string)
		if !ok || !langs[lang] || len(s) < 1 || len(s) > 80 || !plainText(s) {
			return Entry{}, refuse("bad_fields", "an organisation name is 1 to 80 characters of plain text, in en, nl or fr")
		}
		out.Org[lang] = s
	}
	if out.Listed, ok = pub["listed"].(bool); !ok {
		return Entry{}, refuse("bad_fields", "listed is true or false")
	}
	for key, into := range map[string]*map[string]string{"application": &out.App, "team": &out.Team} {
		x, present := pub[key]
		if !present {
			continue
		}
		m, ok := x.(map[string]any)
		if !ok || len(m) == 0 {
			return Entry{}, refuse("bad_fields", "%s is a name per language", key)
		}
		*into = map[string]string{}
		for lang, n := range m {
			s, ok := n.(string)
			if !ok || !langs[lang] || len(s) < 1 || len(s) > 80 || !plainText(s) {
				return Entry{}, refuse("bad_fields", "an %s name is 1 to 80 characters of plain text, in en, nl or fr", key)
			}
			(*into)[lang] = s
		}
	}
	if c, present := pub["contact"]; present {
		s, _ := c.(string)
		if !roleMail.MatchString(s) && !(strings.HasPrefix(s, "https://") && len(s) < 200 && !strings.ContainsAny(s, " \"'<>")) {
			return Entry{}, refuse("bad_fields", "an entry's contact is a role mailbox (access@, help@ and the like) or an https page")
		}
		out.Contact = s
	}
	if sf, present := pub["sends_from"]; present {
		s, _ := sf.(string)
		if !hostRe.MatchString(s) || len(s) > 253 || s == v.LobbyHost || strings.HasSuffix(v.LobbyHost, "."+s) {
			return Entry{}, refuse("bad_fields", "sends_from is the domain the organisation's own mail comes from, in lower "+
				"case, never the lobby's")
		}
		out.SendsFrom = s
	}
	if lg, present := pub["logo"]; present {
		sha, logo, rr := checkLogo(lg, h)
		if rr != nil {
			return Entry{}, rr
		}
		out.Logo, logos[sha] = sha, logo
	}
	rt, ok := e["routing"].(map[string]any)
	if !ok || !kccanon.KeysAre(rt, "kind", "values") {
		return Entry{}, refuse("bad_fields", "routing has exactly kind and values")
	}
	out.Routing, _ = rt["kind"].(string)
	if !routing[out.Routing] {
		return Entry{}, refuse("bad_fields", "routing kind is open, organisation or package")
	}
	vals, ok := rt["values"].([]any)
	if !ok || (out.Routing == "open") != (len(vals) == 0) || len(vals) > 256 {
		return Entry{}, refuse("bad_fields", "an open entry has no routing values; others have 1 to 256")
	}
	for _, x := range vals {
		s, _ := x.(string)
		if len(s) < 1 || len(s) > 200 {
			return Entry{}, refuse("bad_fields", "a routing value is 1 to 200 characters")
		}
		out.RouteHashes = append(out.RouteHashes, v.routeHash(s))
	}
	sort.Strings(out.RouteHashes)
	if !out.Listed && out.Routing == "open" {
		return Entry{}, refuse("bad_fields", "an unlisted entry is reached only by its codes, so it has routing values")
	}
	return out, nil
}

// checkLogo accepts a PNG or WebP of at most 32 KB whose SHA-256 the lobby's operator approved for this home: never an
// SVG (it can carry script), never a logo another home could put up as its own (point 43).
func checkLogo(x any, h Home) (string, Logo, *Refusal) {
	m, ok := x.(map[string]any)
	if !ok || !kccanon.KeysAre(m, "type", "data") {
		return "", Logo{}, refuse("bad_fields", "a logo is exactly {type, data}")
	}
	typ, _ := m["type"].(string)
	b64, _ := m["data"].(string)
	data, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(data) == 0 || len(data) > 32<<10 {
		return "", Logo{}, refuse("bad_logo", "a logo is base64 of at most 32 KB")
	}
	isPNG := len(data) > 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	isWebP := len(data) > 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	if !(typ == "image/png" && isPNG) && !(typ == "image/webp" && isWebP) {
		return "", Logo{}, refuse("bad_logo", "a logo is a PNG or a WebP image, and its type says which")
	}
	sha := hex.EncodeToString(sha256Of(data))
	for _, a := range h.ApprovedLogos {
		if a == sha {
			return sha, Logo{Type: typ, Data: data}, nil
		}
	}
	return "", Logo{}, refuse("logo_not_approved", "this logo is not approved for this home; ask the lobby's operator to "+
		"approve its SHA-256 %s", sha)
}

// keysWithin: m has every key of must and no key outside must and may.
func keysWithin(m map[string]any, must []string, may ...string) bool {
	for _, k := range must {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	allowed := map[string]bool{}
	for _, k := range append(append([]string{}, must...), may...) {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return false
		}
	}
	return true
}

func (v *Verifier) routeHash(s string) string {
	m := hmac.New(sha256.New, v.RoutingKey)
	m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil))
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func parseTime(x any) (time.Time, *Refusal) {
	s, _ := x.(string)
	if !timeRe.MatchString(s) {
		return time.Time{}, refuse("bad_fields", "a time is like 2026-11-28T10:00:00Z")
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, refuse("bad_fields", "a time is like 2026-11-28T10:00:00Z")
	}
	return t.UTC(), nil
}

// plainText: no control characters and no bidirectional overrides (point 39).
func plainText(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}
