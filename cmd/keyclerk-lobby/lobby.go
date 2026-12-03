// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"keyclerk.invalid/kccanon"
)

// The lobby's own formats (decision 0036 points 30 to 32, 36).
const (
	AttestFormat = "kc-lobby-attest-v1"
	AnswerFormat = "kc-lobby-answer-v1"
	FetchFormat  = "kc-lobby-fetch-v1"
	AckFormat    = "kc-lobby-ack-v1"

	codeTTL     = 15 * time.Minute
	codeTries   = 5
	ackGrace    = 24 * time.Hour
	maxFetch    = 100
	fetchBytes  = 1 << 20 // a fetch answer carries at most about 1 MiB of envelopes
	attestRoom  = 1400    // bytes the attestation takes in a request's plaintext, at most
	maxFields   = 16
	maxFieldLen = 500
)

var (
	fieldKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	localRe    = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]{1,64}$`)
	labelRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Budgets are per home, per entry, per network and per address (point 35); never global.
type Budgets struct {
	HomePerDay    int `json:"home_per_day"`
	EntryPerDay   int `json:"entry_per_day"`
	NetworkPerHr  int `json:"network_per_hour"`
	AddressPerDay int `json:"address_per_day"`
}

// NetworkPerHr counts per IPv6 /64 or IPv4 address; behind a company's NAT everyone shares one, so it is not the main
// guard (found in the 2026-11-28 walks: a partner onboarding thirty people would stop at the tenth). The address,
// entry and home budgets are, with proof of work for a deployment that wants it.
var defaultBudgets = Budgets{HomePerDay: 1000, EntryPerDay: 300, NetworkPerHr: 60, AddressPerDay: 3}

// Queued is one sealed request waiting for its home. The envelope is ciphertext only.
type Queued struct {
	Seq      int64          `json:"seq"`
	Ref      string         `json:"ref"`
	Envelope map[string]any `json:"envelope"`
	Digest   string         `json:"digest"`
	AckedAt  time.Time      `json:"acked_at,omitzero"`
	Outcome  string         `json:"outcome,omitempty"`
}

// HomeState is what the lobby keeps per home: the manifest it applies and the home's queue.
type HomeState struct {
	Serial   int64           `json:"serial"`
	Digest   string          `json:"digest"`
	EncKey   string          `json:"enc_key"`
	EncKeyID string          `json:"enc_key_id"`
	Entries  []Entry         `json:"entries"`
	Logos    map[string]Logo `json:"logos"`
	homeID   string          // not stored: set when the state is loaded or a manifest applied
	NextSeq  int64           `json:"next_seq"`
	Queue    []*Queued       `json:"queue"`
}

// State is everything the store persists: no clear address, no key, no code (points 24, 37, 39).
type State struct {
	Homes     map[string]*HomeState `json:"homes"`
	Nonces    map[string]time.Time  `json:"nonces"`     // fetch and ack nonces until they expire (point 38)
	TimeFloor time.Time             `json:"time_floor"` // the newest home-signed time accepted (point 38)
	Statuses  map[string]*Status    `json:"statuses"`   // by reference: what the home last said (point 40)
	Refs      map[string]*RefInfo   `json:"refs"`       // by reference: sent, received, due, reminded (point 49)
}

// pending is one possession check, memory only. Its request is encrypted under a key derived from the browser's
// session secret, so the lobby cannot read the address while it waits (point 36).
type pending struct {
	kind    string
	entries []string // one entry; a partner report names one per home
	ref     string   // a withdrawal names the request it withdraws
	codeMAC []byte
	linkID  string
	tries   int
	expires time.Time
	lang    string
	blob    []byte // the request under a random data key
	wrapS   []byte // the data key under a key from the session secret (the code path)
	wrapT   []byte // the data key under a key from the link token (the link path, any browser: point 44)
}

// kept is what a done page may still do for 30 minutes: mail the references to the address, once (point 46).
type kept struct {
	addr    string
	refs    []string
	lang    string
	expires time.Time
}

// Mailer sends one plain-text mail through the smarthost (point 21).
type Mailer interface {
	Send(to, subject, body string) error
}

// Lobby is the service's state and rules; the web layer (web.go) only translates.
type Lobby struct {
	mu       sync.Mutex
	key      ed25519.PrivateKey
	keyID    string
	next     ed25519.PrivateKey // announced in every answer while set (key rollover, point 34)
	accept   map[string]bool    // lobby key ids accepted in what homes sign: the next key's and the previous ones
	metrics  *Metrics
	work     *Work  // optional proof of work on the start forms; nil is off
	theme    *theme // the deploying organisation's look; KeyClerk's palette when none is configured
	verifier *Verifier
	store    *Store
	state    State
	budgets  Budgets
	mailer   Mailer
	baseURL  string // the configured public address, never the Host header (point 20)
	clock    func() time.Time

	dayKeys  map[string][]byte // memory only: day -> key for codes and counters (point 39)
	pendings map[string]*pending
	links    map[string]string         // link id -> session id
	kept     map[string]*kept          // keep id -> references a done page may mail
	dones    map[string]*doneFor       // session id -> the last completed request, for GET /{lang}/done
	attempts map[string]*attempt       // session id -> the address typed, sealed under the session, for the code page
	counts   map[string]map[string]int // per day: day- or hour-keyed counters, HMAC-named; today and yesterday only
}

// NewLobby loads the store and wires the verifier to the persisted serials.
func NewLobby(key ed25519.PrivateKey, homes []Home, host, baseURL string, routingKey []byte, store *Store,
	mailer Mailer, b Budgets, clock func() time.Time) (*Lobby, error) {
	l := &Lobby{key: key, keyID: kccanon.KeyID(kccanon.PublicHex(key)), store: store, budgets: b, mailer: mailer,
		baseURL: strings.TrimRight(baseURL, "/"), clock: clock, dayKeys: map[string][]byte{},
		pendings: map[string]*pending{}, links: map[string]string{}, counts: map[string]map[string]int{}, accept: map[string]bool{},
		kept: map[string]*kept{}, theme: mustTheme(nil), dones: map[string]*doneFor{},
		attempts: map[string]*attempt{},
		metrics:  NewMetrics()}
	if err := store.Load(&l.state); err != nil {
		return nil, fmt.Errorf("the state file does not load: %v", err)
	}
	if l.state.Homes == nil {
		l.state.Homes = map[string]*HomeState{}
	}
	if l.state.Nonces == nil {
		l.state.Nonces = map[string]time.Time{}
	}
	if l.state.Statuses == nil {
		l.state.Statuses = map[string]*Status{}
	}
	if l.state.Refs == nil {
		l.state.Refs = map[string]*RefInfo{}
	}
	for id, hs := range l.state.Homes {
		hs.homeID = id
	}
	byKey := map[string]Home{}
	for _, h := range homes {
		byKey[h.KeyHex] = h
	}
	l.verifier = &Verifier{Homes: byKey, LobbyKeyID: l.keyID, AlsoAccept: l.accept, LobbyHost: host,
		RoutingKey: routingKey, Now: l.now,
		HighestSeen: func(home string) int64 {
			if s := l.state.Homes[home]; s != nil {
				return s.Serial
			}
			return 0
		}}
	return l, nil
}

// now is the clock, never earlier than the newest home-signed time accepted (point 38).
func (l *Lobby) now() time.Time {
	t := l.clock().UTC().Truncate(time.Second)
	if t.Before(l.state.TimeFloor) {
		return l.state.TimeFloor
	}
	return t
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Rollover announces the next lobby key in every answer and accepts calls naming it; previous lists the ids of keys
// this lobby signed with before, still accepted from homes that have not seen the new one (point 34). A compromised
// key is not rolled over: homes re-pin out of band.
func (l *Lobby) Rollover(next ed25519.PrivateKey, previous []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.next = next
	if next != nil {
		l.accept[kccanon.KeyID(kccanon.PublicHex(next))] = true
	}
	for _, id := range previous {
		l.accept[id] = true
	}
}

func (l *Lobby) answer(kind string, body map[string]any) map[string]any {
	body["kind"], body["at"], body["lobby"] = kind, stamp(l.now()), l.keyID
	if l.next != nil {
		body["next_lobby_key"] = kccanon.PublicHex(l.next)
	}
	l.metrics.Inc("answers_" + kind)
	s, err := kccanon.Seal(l.key, body, AnswerFormat)
	if err != nil {
		panic(err) // bodies are built here from checked values; an error is a bug
	}
	return s
}

func (l *Lobby) save() *Refusal {
	if err := l.store.Save(l.state); err != nil {
		return refuse("store", "the lobby could not store the change; nothing was accepted")
	}
	return nil
}

// --- homes: manifest, fetch, acknowledge --------------------------------------------------------------------------

// ApplyManifest verifies and applies a home's manifest; a routing overlap with another home is refused without
// naming it (point 29).
func (l *Lobby) ApplyManifest(sealed any) (map[string]any, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	m, r := l.verifier.Verify(sealed)
	if r != nil {
		return nil, r
	}
	mine := map[string]bool{}
	for _, e := range m.Entries {
		for _, h := range e.RouteHashes {
			mine[h] = true
		}
	}
	for id, hs := range l.state.Homes {
		if id == m.Home {
			continue
		}
		for _, e := range hs.Entries {
			for _, h := range e.RouteHashes {
				if mine[h] {
					return nil, refuse("conflict", "a routing value is not available; the lobby's operator can help")
				}
			}
		}
	}
	hs := l.state.Homes[m.Home]
	if hs == nil {
		hs = &HomeState{NextSeq: 1}
		l.state.Homes[m.Home] = hs
	}
	hs.Serial, hs.Digest, hs.EncKey, hs.EncKeyID, hs.Entries = m.Serial, m.Digest, m.EncKey, m.EncKeyID, m.Entries
	hs.Logos = m.Logos
	hs.homeID = m.Home
	l.raiseFloor(m.At)
	if r := l.save(); r != nil {
		return nil, r
	}
	return l.answer("manifest", map[string]any{"home": m.Home, "manifest_serial": m.Serial,
		"manifest_digest": m.Digest}), nil
}

func (l *Lobby) raiseFloor(t time.Time) {
	if t.After(l.state.TimeFloor) {
		l.state.TimeFloor = t
	}
}

// signedCall opens a home's fetch or acknowledgement: a registered signer naming itself and this lobby, a fresh time,
// an unused nonce, the method and path it was sent to (point 17).
func (l *Lobby) signedCall(sealed any, format, path string, keys ...string) (map[string]any, string, *Refusal) {
	h, r := l.verifier.homeOf(sealed)
	if r != nil {
		return nil, "", r
	}
	obj, err := kccanon.Unseal(sealed, h.KeyHex, format)
	if err != nil {
		return nil, "", refuse("bad_signature", "%v", err)
	}
	want := append([]string{"format", "key_id", "home", "lobby", "method", "path", "nonce", "at"}, keys...)
	if !kccanon.KeysAre(obj, want...) {
		return nil, "", refuse("bad_fields", "a %s has exactly %s", format, strings.Join(want, ", "))
	}
	if lid, _ := obj["lobby"].(string); obj["home"] != h.ID || (lid != l.keyID && !l.accept[lid]) {
		return nil, "", refuse("wrong_party", "signed for another home or lobby")
	}
	if obj["method"] != "POST" || obj["path"] != path {
		return nil, "", refuse("wrong_path", "signed for another method or path")
	}
	nonce, _ := obj["nonce"].(string)
	if len(nonce) != 32 || strings.Trim(nonce, "0123456789abcdef") != "" {
		return nil, "", refuse("bad_fields", "a nonce is 32 lower-case hex characters")
	}
	at, rr := parseTime(obj["at"])
	if rr != nil {
		return nil, "", rr
	}
	now := l.now()
	if d := now.Sub(at); d > maxSkew || d < -maxSkew {
		return nil, "", refuse("not_fresh", "the signed time is more than 5 minutes from the lobby's")
	}
	for n, exp := range l.state.Nonces {
		if now.After(exp) {
			delete(l.state.Nonces, n)
		}
	}
	if _, used := l.state.Nonces[nonce]; used {
		return nil, "", refuse("replay", "this nonce was used")
	}
	l.state.Nonces[nonce] = at.Add(2 * maxSkew)
	l.raiseFloor(at)
	if l.state.Homes[h.ID] == nil {
		return nil, "", refuse("no_manifest", "publish a manifest first")
	}
	return obj, h.ID, nil
}

// Fetch answers a home's signed fetch with the envelopes after its cursor, signed (points 30, 32).
func (l *Lobby) Fetch(sealed any) (map[string]any, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	obj, home, r := l.signedCall(sealed, FetchFormat, "/home/fetch", "after", "limit")
	if r != nil {
		return nil, r
	}
	after, ok1 := obj["after"].(int64)
	limit, ok2 := obj["limit"].(int64)
	if !ok1 || !ok2 || limit < 1 || limit > maxFetch {
		return nil, refuse("bad_fields", "after is a whole number and limit 1 to %d", maxFetch)
	}
	hs := l.state.Homes[home]
	l.purge(hs)
	items, size, last := []any{}, 0, after
	for _, q := range hs.Queue {
		if q.Seq <= after || !q.AckedAt.IsZero() {
			continue
		}
		b, _ := kccanon.Encode(q.Envelope)
		if int64(len(items)) == limit || (len(items) > 0 && size+len(b) > fetchBytes) {
			break
		}
		items = append(items, map[string]any{"seq": q.Seq, "ref": q.Ref, "envelope": q.Envelope, "digest": q.Digest})
		size += len(b)
		last = q.Seq
	}
	if r := l.save(); r != nil {
		return nil, r
	}
	return l.answer("fetch", map[string]any{"home": home, "nonce": obj["nonce"], "after": after, "last": last,
		"next_seq": hs.NextSeq, "manifest_serial": hs.Serial, "manifest_digest": hs.Digest, "items": items,
		"counts": l.homeCounts(home, hs)}), nil
}

// Acknowledge records what the home received, by digest and outcome; ciphertext goes 24 hours later (point 17, 32).
func (l *Lobby) Acknowledge(sealed any) (map[string]any, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	obj, home, r := l.signedCall(sealed, AckFormat, "/home/ack", "items")
	if r != nil {
		return nil, r
	}
	list, ok := obj["items"].([]any)
	if !ok || len(list) < 1 || len(list) > maxFetch {
		return nil, refuse("bad_fields", "items lists 1 to %d acknowledgements", maxFetch)
	}
	hs := l.state.Homes[home]
	byDigest := map[string]*Queued{}
	for _, q := range hs.Queue {
		byDigest[q.Digest] = q
	}
	acked, unknown := []any{}, []any{}
	now := l.now()
	for _, x := range list {
		it, ok := x.(map[string]any)
		if !ok || !kccanon.KeysAre(it, "digest", "outcome") || (it["outcome"] != "opened" && it["outcome"] != "failed") {
			return nil, refuse("bad_fields", "an acknowledgement is {digest, outcome: opened or failed}")
		}
		d, _ := it["digest"].(string)
		q := byDigest[d]
		if q == nil {
			unknown = append(unknown, d)
			continue
		}
		if q.AckedAt.IsZero() {
			q.AckedAt, q.Outcome = now, it["outcome"].(string)
			if ri := l.state.Refs[q.Ref]; ri != nil && ri.Received.IsZero() {
				ri.Received, ri.Outcome = now, q.Outcome // the home's own signed word that it received (or could not open) it
			}
		}
		acked = append(acked, d)
	}
	if r := l.save(); r != nil {
		return nil, r
	}
	return l.answer("ack", map[string]any{"home": home, "nonce": obj["nonce"], "acked": acked, "unknown": unknown}), nil
}

// homeCounts are the home's own numbers, delivered over its pull channel rather than as metric labels (point 22).
func (l *Lobby) homeCounts(home string, hs *HomeState) map[string]any {
	waiting := int64(0)
	for _, q := range hs.Queue {
		if q.AckedAt.IsZero() {
			waiting++
		}
	}
	return map[string]any{"waiting": waiting, "started_today": l.metrics.startedToday(home, l.now())}
}

func (l *Lobby) purge(hs *HomeState) {
	now, keep := l.now(), hs.Queue[:0]
	for _, q := range hs.Queue {
		if q.AckedAt.IsZero() || now.Sub(q.AckedAt) < ackGrace {
			keep = append(keep, q)
		}
	}
	hs.Queue = keep
}

// --- small helpers ------------------------------------------------------------------------------------------------

func fieldsAny(f map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range f {
		out[k] = v
	}
	return out
}

func containsHash(list []string, h string) bool {
	for _, x := range list {
		if hmac.Equal([]byte(x), []byte(h)) {
			return true
		}
	}
	return false
}

func firstTitle(t map[string]string) string {
	if s, ok := t["en"]; ok {
		return s
	}
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return t[keys[0]]
}

func sessionID(secret []byte) string { return hex.EncodeToString(sha256Of(secret)) }

func randomToken() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func randomCode() string {
	var b [8]byte
	rand.Read(b[:])
	return fmt.Sprintf("%08d", binary.BigEndian.Uint64(b[:])%100000000)
}

// pendingKey derives the key that wraps a pending request's data key from a session secret or a link token.
func pendingKey(secret []byte, path string) []byte {
	k, _ := hkdf.Key(sha256.New, secret, nil, "kc-lobby-pending-v1|"+path, 32)
	return k
}

// sealGCM returns nonce || ciphertext.
func sealGCM(key, plain []byte) []byte {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	return append(nonce, gcm.Seal(nil, nonce, plain, nil)...)
}

func openGCM(key, blob []byte) ([]byte, error) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	if len(blob) < gcm.NonceSize() {
		return nil, errors.New("short")
	}
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
}
