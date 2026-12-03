// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"time"

	"keyclerk.invalid/kccanon"
)

// Request kinds (decision 0036): an access request to one entry; a data-protection request to the home of an entry the
// requester picks (Q6, point 40); a partner report sealed separately to each home it names, with no link kept between
// the copies (Q8); and a withdrawal of an earlier request, sealed to the home that holds it (point 40).
const (
	KindAccess         = "access"
	KindDataProtection = "data_protection"
	KindPartnerReport  = "partner_report"
	KindWithdraw       = "withdraw"
	KindRemind         = "remind" // an overdue request, reminded (point 49): at most once every remindEvery

	remindEvery = 3 * 24 * time.Hour

	StatusFormat     = "kc-lobby-status-v1"
	maxQueuedPerHome = 5000
	maxKeep          = 180 * 24 * time.Hour
	maxReportHomes   = 8
)

var (
	refRe  = regexp.MustCompile(`^r-[0-9a-f]{16}$`)
	rights = map[string]bool{"access": true, "erasure": true, "rectification": true, "restriction": true,
		"objection": true, "portability": true}
	whos   = map[string]bool{"": true, "you": true, "organisation": true, "team": true, "sponsor": true}
	states = map[string]bool{"received": true, "in_review": true, "needs_evidence": true, "approved": true,
		"refused": true, "withdrawn": true, "ask_again": true, "expired": true, "answered": true}
)

// RefInfo is what the lobby itself saw of a reference: when it was sealed, when the home acknowledged it (the home's
// signed word), when its answer is due by the entry's signed wait, and when it was last reminded. No personal data.
type RefInfo struct {
	Home     string    `json:"home"`
	Entry    string    `json:"entry"`
	Kind     string    `json:"kind"`
	Sent     time.Time `json:"sent"`
	Received time.Time `json:"received"`
	Outcome  string    `json:"outcome"`
	Due      time.Time `json:"due"`
	Reminded time.Time `json:"reminded"`
	Keep     time.Time `json:"keep"`
	// AddrTag ties the reference to the address that confirmed it (#27): a keyed tag, never the address, so only
	// that address can withdraw it. Empty for references made before the tag existed; their home checks (point 40).
	AddrTag string `json:"addr_tag,omitempty"`
}

var finalStates = map[string]bool{"approved": true, "refused": true, "withdrawn": true, "expired": true, "answered": true}

// Status is what a home said about one of its references; the lobby computes none of it (point 7).
type Status struct {
	Home         string            `json:"home"`
	Serial       int64             `json:"serial"`
	At           time.Time         `json:"at"`
	State        string            `json:"state"`
	Who          string            `json:"who"`  // who acts next: you, organisation, sponsor, or "" (point 47)
	Text         map[string]string `json:"text"` // the home's own words, per language
	NextDeadline string            `json:"next_deadline"`
	KeepUntil    time.Time         `json:"keep_until"`
}

// PublicEntry is all a requester sees of an entry: never its routing (point 28).
type PublicEntry struct {
	ID          string
	Titles      map[string]string
	Notice      string
	BrokerHosts []string
	Routed      bool // the requester types an organisation or package code
	Org         map[string]string
	Logo        string            // the logo's SHA-256, served at /static/logo/<sha>
	App, Team   map[string]string // the application and its owner team (point 50), when the entry names them
	SendsFrom   string            // the domain the organisation's invitation comes from (0036 L3)
}

// Entries lists the public part of every listed entry, sorted by id; unlisted entries are never shown nor counted
// (point 43): they are reached only through their invitation codes.
func (l *Lobby) Entries() []PublicEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []PublicEntry{}
	for _, hs := range l.state.Homes {
		for _, e := range hs.Entries {
			if !e.Listed {
				continue
			}
			out = append(out, PublicEntry{ID: e.ID, Titles: e.Titles, Notice: e.Notice, BrokerHosts: e.BrokerHosts,
				Routed: e.Routing != "open", Org: e.Org, Logo: e.Logo, App: e.App, Team: e.Team, SendsFrom: e.SendsFrom})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// sendersLocked lists the sending domains of the entries a request goes to ("home\x00entry"), for a caller holding
// the lock: the domains the organisations' own mail will come from, named in advance (decision 0036, L3).
func (l *Lobby) sendersLocked(entries []string) string {
	seen, out := map[string]bool{}, []string{}
	for _, he := range entries {
		id := he[strings.IndexByte(he, 0)+1:]
		if id == "" {
			continue
		}
		if _, e := l.findEntry(id); e != nil && e.SendsFrom != "" && !seen[e.SendsFrom] {
			seen[e.SendsFrom] = true
			out = append(out, e.SendsFrom)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// Senders is sendersLocked for callers outside the lock.
func (l *Lobby) Senders(entryIDs []string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	pairs := make([]string, len(entryIDs))
	for i, id := range entryIDs {
		pairs[i] = "\x00" + id
	}
	return l.sendersLocked(pairs)
}

// findEntryLocked takes the lobby's lock around findEntry, for callers outside it.
func (l *Lobby) findEntryLocked(id string) (string, *Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.findEntry(id)
}

func (l *Lobby) findEntry(id string) (string, *Entry) {
	for home, hs := range l.state.Homes {
		for i := range hs.Entries {
			if hs.Entries[i].ID == id {
				return home, &hs.Entries[i]
			}
		}
	}
	return "", nil
}

// byCode finds the entry an invitation code opens, listed or not; nothing found is the uniform answer (points 28, 43).
func (l *Lobby) byCode(route string) ([]target, bool, *Refusal) {
	h := l.verifier.routeHash(route)
	for home, hs := range l.state.Homes {
		for _, e := range hs.Entries {
			if e.Routing != "open" && containsHash(e.RouteHashes, h) {
				return []target{{home, e.ID}}, false, nil
			}
		}
	}
	return nil, true, nil
}

// LogoBySHA is a logo some home's manifest delivered, for /static/logo/<sha>.
func (l *Lobby) LogoBySHA(sha string) (Logo, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, hs := range l.state.Homes {
		if lg, ok := hs.Logos[sha]; ok {
			return lg, true
		}
	}
	return Logo{}, false
}

// canRemind: only an overdue request without a final answer, at most once every three days (point 49).
func (l *Lobby) canRemind(ref string, ri *RefInfo) *Refusal {
	now := l.now()
	if s := l.state.Statuses[ref]; s != nil && finalStates[s.State] {
		return refuse("remind_final", "this request has its answer")
	}
	if ri.Due.IsZero() || now.Before(ri.Due) {
		return refuse("remind_not_due", "the answer is not due yet")
	}
	if !ri.Reminded.IsZero() && now.Before(ri.Reminded.Add(remindEvery)) {
		return refuse("remind_recent", "this request was reminded less than three days ago")
	}
	return nil
}

// homeOfRef finds the home a reference belongs to, from its queue or its statuses; "" when unknown.
func (l *Lobby) homeOfRef(ref string) string {
	if s := l.state.Statuses[ref]; s != nil {
		return s.Home
	}
	if ri := l.state.Refs[ref]; ri != nil {
		return ri.Home
	}
	for home, hs := range l.state.Homes {
		for _, q := range hs.Queue {
			if q.Ref == ref {
				return home
			}
		}
	}
	return ""
}

func (l *Lobby) dayKey(t time.Time) []byte {
	day := t.Format("2006-01-02")
	k, ok := l.dayKeys[day]
	if !ok {
		k = randomToken()
		l.dayKeys[day] = k
		for d := range l.dayKeys { // today and yesterday only
			if d < t.Add(-24*time.Hour).Format("2006-01-02") {
				delete(l.dayKeys, d)
			}
		}
	}
	return k
}

// count adds one to a named counter for this day (or hour) and says whether it stays within limit.
// Counters live as long as their day key (today and yesterday): a flood of distinct addresses never grows the
// lobby's memory past two days of counters, and nothing outlives the key that could name it (decision 0036, L2/L4).
func (l *Lobby) count(limit int, window string, parts ...string) bool {
	now := l.now()
	day := now.Format("2006-01-02")
	k := hex.EncodeToString(mac(l.dayKey(now), append([]string{window, bucket(now, window)}, parts...)...))
	m := l.counts[day]
	if m == nil {
		m = map[string]int{}
		l.counts[day] = m
		for d := range l.counts {
			if d < now.Add(-24*time.Hour).Format("2006-01-02") {
				delete(l.counts, d)
			}
		}
	}
	if m[k] >= limit {
		return false
	}
	m[k]++
	return true
}

func bucket(t time.Time, window string) string {
	if window == "hour" {
		return t.Format("2006-01-02T15")
	}
	return t.Format("2006-01-02")
}

// NormalAddress returns the address with its domain lower-case, or false: ASCII, a dot-atom local part, a domain of
// A-labels (point 33). Internationalised domains arrive here already as A-labels (xn--).
func NormalAddress(s string) (string, bool) {
	if len(s) > 254 || strings.Count(s, "@") != 1 {
		return "", false
	}
	local, domain, _ := strings.Cut(s, "@")
	if !localRe.MatchString(local) || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.Contains(local, "..") {
		return "", false
	}
	domain = strings.ToLower(domain)
	labels := strings.Split(domain, ".")
	if len(labels) < 2 || len(domain) > 253 {
		return "", false
	}
	for _, lb := range labels {
		if !labelRe.MatchString(lb) {
			return "", false
		}
	}
	return local + "@" + domain, true
}

// StartRequest is a requester's first step, for any kind.
type StartRequest struct {
	Kind    string
	Entries []string // access, data protection: one; partner report: one per home it concerns
	Ref     string   // withdraw: the reference withdrawn
	Address string
	Route   string // access to a routed entry: the organisation or package code
	Fields  map[string]string
	Session []byte // the browser's session secret, 32 bytes
	Lang    string // the page's language: the code mail and the sealed request carry it (point 42)
	Network string // the client's /64 or IPv4 address, from the configured source (point 19)
}

// target is one home a request will be sealed to, and the entry it names there ("" for a withdrawal).
type target struct{ home, entry string }

// targets checks a request's kind and destinations. silent=true means: give the uniform answer and send nothing
// (point 28); the requester learns nothing about routing or about references that are not theirs.
func (l *Lobby) targets(req StartRequest) (out []target, silent bool, r *Refusal) {
	switch req.Kind {
	case KindAccess, KindDataProtection:
		if req.Kind == KindAccess && len(req.Entries) == 0 && req.Route != "" {
			return l.byCode(req.Route)
		}
		if len(req.Entries) != 1 {
			return nil, false, refuse("bad_fields", "pick one entry")
		}
		home, e := l.findEntry(req.Entries[0])
		if e == nil {
			return nil, false, refuse("no_entry", "this entry is not offered")
		}
		if req.Kind == KindAccess && e.Routing != "open" && !containsHash(e.RouteHashes, l.verifier.routeHash(req.Route)) {
			return nil, true, nil
		}
		if req.Kind == KindDataProtection && !rights[req.Fields["right"]] {
			return nil, false, refuse("bad_fields", "pick which right you exercise")
		}
		return []target{{home, e.ID}}, false, nil
	case KindPartnerReport:
		if len(req.Entries) < 1 || len(req.Entries) > maxReportHomes {
			return nil, false, refuse("bad_fields", "pick 1 to %d organisations", maxReportHomes)
		}
		seen := map[string]bool{}
		for _, id := range req.Entries {
			home, e := l.findEntry(id)
			if e == nil {
				return nil, false, refuse("no_entry", "an entry is not offered")
			}
			if !seen[home] { // one copy per home, whichever of its entries were ticked
				seen[home] = true
				out = append(out, target{home, e.ID})
			}
		}
		if strings.TrimSpace(req.Fields["organisation"]) == "" || strings.TrimSpace(req.Fields["report"]) == "" {
			return nil, false, refuse("bad_fields", "name your organisation and say what you report")
		}
		return out, false, nil
	case KindWithdraw:
		if !refRe.MatchString(req.Ref) {
			return nil, false, refuse("bad_fields", "a reference looks like r-0123456789abcdef")
		}
		home := l.homeOfRef(req.Ref)
		if home == "" {
			return nil, true, nil // uniform: whether a reference exists is not told
		}
		if addr, ok := NormalAddress(req.Address); ok && !l.addrMatches(req.Ref, addr) {
			return nil, true, nil // uniform too: the address is not proven yet, so a mismatch must not be told (#27)
		}
		return []target{{home, ""}}, false, nil
	case KindRemind:
		ri := l.state.Refs[req.Ref]
		if !refRe.MatchString(req.Ref) || ri == nil {
			return nil, true, nil
		}
		if r := l.canRemind(req.Ref, ri); r != nil {
			return nil, false, r
		}
		return []target{{ri.Home, ""}}, false, nil
	}
	return nil, false, refuse("bad_fields", "an unknown request kind")
}

// Start checks the input, sizes, destinations and budgets before anything is consumed, then mails a code and a link.
// A nil refusal is the uniform answer: "if this is in order, a mail with a code follows".
func (l *Lobby) Start(req StartRequest) *Refusal {
	l.mu.Lock()
	defer l.mu.Unlock()
	addr, ok := NormalAddress(req.Address)
	if !ok {
		return refuse("bad_address", "enter an email address like name@example.org")
	}
	if len(req.Fields) > maxFields {
		return refuse("bad_fields", "too many fields")
	}
	for k, v := range req.Fields {
		limit := maxFieldLen
		if k == "report" || k == "details" {
			limit = 2000
		}
		if !fieldKeyRe.MatchString(k) || len(v) > limit || !plainText(strings.ReplaceAll(v, "\n", " ")) {
			return refuse("bad_fields", "a field is at most %d characters of plain text", limit)
		}
	}
	fields := fieldsAny(req.Fields)
	if req.Kind == KindWithdraw || req.Kind == KindRemind {
		fields = map[string]any{"reference": req.Ref} // the home matches it to the request it names
	}
	fieldBytes, _ := kccanon.Encode(fields)
	if len(fieldBytes)+len(addr)+attestRoom > kccanon.MaxPlaintext {
		return refuse("too_large", "the request is too large; shorten the text")
	}
	if len(req.Session) != 32 {
		return refuse("no_session", "open the lobby's page again")
	}
	l.rememberAttempt(req.Session, addr)
	if !l.count(l.budgets.NetworkPerHr, "hour", "net", req.Network) {
		return refuse("busy", "too many requests from your network; try again in an hour")
	}
	tgs, silent, r := l.targets(req)
	if r != nil {
		return r
	}
	if silent {
		return nil
	}
	for _, tg := range tgs {
		if len(l.state.Homes[tg.home].Queue) >= maxQueuedPerHome {
			return refuse("busy", "the organisation has too many open requests; try again later")
		}
		if !l.count(l.budgets.HomePerDay, "day", "home", tg.home) ||
			(tg.entry != "" && !l.count(l.budgets.EntryPerDay, "day", "entry", tg.entry)) {
			return refuse("busy", "the lobby is busy for this organisation; try again tomorrow")
		}
	}
	if !l.count(l.budgets.AddressPerDay, "day", "addr", addr) {
		return nil // uniform: an address gets a few mails a day, and nobody learns it was asked for
	}
	sid := sessionID(req.Session)
	if old := l.pendings[sid]; old != nil {
		delete(l.links, old.linkID)
	}
	if !langs[req.Lang] {
		req.Lang = "en"
	}
	payload, _ := kccanon.Encode(map[string]any{"address": addr, "fields": fields})
	code, token, now := randomCode(), randomToken(), l.now()
	dataKey := randomToken()
	entries := []string{}
	for _, tg := range tgs {
		entries = append(entries, tg.home+"\x00"+tg.entry)
	}
	p := &pending{kind: req.Kind, entries: entries, ref: req.Ref, codeMAC: mac(l.dayKey(now), sid, code),
		linkID: sessionID(token), expires: now.Add(codeTTL), lang: req.Lang, blob: sealGCM(dataKey, payload),
		wrapS: sealGCM(pendingKey(req.Session, "session"), dataKey), wrapT: sealGCM(pendingKey(token, "link"), dataKey)}
	l.pendings[sid] = p
	l.links[p.linkID] = sid
	link := l.baseURL + "/" + req.Lang + "/l/" + base64.RawURLEncoding.EncodeToString(token)
	body := T(req.Lang, "mail.code.body", code[:4]+" "+code[4:], link, stamp(p.expires)[11:16]+" UTC")
	if s := l.sendersLocked(entries); s != "" { // named in advance, so the invitation is not taken for phishing (L3)
		body += "\n" + T(req.Lang, "mail.code.sender", s) + "\n"
	}
	if err := l.mailer.Send(addr, T(req.Lang, "mail.code.subject"), body); err != nil {
		l.drop(sid)
		l.metrics.Inc("mail_failures")
		return refuse("mail", "the mail could not be sent; try again later")
	}
	l.metrics.Inc("codes_sent")
	for _, tg := range tgs {
		l.metrics.HomeStarted(tg.home, now)
	}
	return nil
}

// Confirm completes a pending check with the code typed into the same browser session.
func (l *Lobby) Confirm(session []byte, code string) (Done, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sid := sessionID(session)
	p := l.pendings[sid]
	if p == nil || l.now().After(p.expires) {
		l.drop(sid)
		return Done{}, refuse("no_pending", "start again: the code is past its 15 minutes or was never asked for")
	}
	ok := false
	for _, k := range l.dayKeys { // a code made just before midnight was keyed with yesterday's key
		if hmac.Equal(mac(k, sid, code), p.codeMAC) {
			ok = true
		}
	}
	if !ok {
		p.tries++
		if p.tries >= codeTries {
			l.drop(sid)
			return Done{}, refuse("too_many_tries", "five wrong codes: start again")
		}
		return Done{}, refuse("wrong_code", "that code is not right; %d tries left", codeTries-p.tries)
	}
	dataKey, err := openGCM(pendingKey(session, "session"), p.wrapS)
	if err != nil {
		l.drop(sid)
		return Done{}, refuse("no_pending", "start again")
	}
	return l.complete(sid, dataKey, p, "code")
}

// LinkView is what the link page shows before anything completes: the whole request, so the person holding the mail
// can see what they would confirm, in any browser (point 44).
type LinkView struct {
	Summary string
	Address string
	Fields  map[string]any
	Lang    string
}

// linkPending finds the pending request a link token opens, and its data key; the link page never reads or sets the
// session cookie (a mail app sends no SameSite=Strict cookie, and minting one would replace the requester's session).
func (l *Lobby) linkPending(token []byte) (string, *pending, []byte) {
	sid, ok := l.links[sessionID(token)]
	p := l.pendings[sid]
	if !ok || p == nil || l.now().After(p.expires) {
		return "", nil, nil
	}
	dataKey, err := openGCM(pendingKey(token, "link"), p.wrapT)
	if err != nil {
		return "", nil, nil
	}
	return sid, p, dataKey
}

// LinkSummary is what a mailed link would confirm, read with the token alone.
func (l *Lobby) LinkSummary(token []byte, lang string) (LinkView, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, p, dataKey := l.linkPending(token)
	if p == nil {
		return LinkView{}, false
	}
	payload, err := openGCM(dataKey, p.blob)
	if err != nil {
		return LinkView{}, false
	}
	inner, err := kccanon.Object(payload)
	if err != nil {
		return LinkView{}, false
	}
	fields, _ := inner["fields"].(map[string]any)
	addr, _ := inner["address"].(string)
	return LinkView{Summary: l.summary(p, lang), Address: addr, Fields: fields, Lang: p.lang}, true
}

// NotMe drops the pending request a mailed link names ("This was not me", point 44).
func (l *Lobby) NotMe(token []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if sid, p, _ := l.linkPending(token); p != nil {
		l.drop(sid)
		l.metrics.Inc("link_not_me")
	}
}

// summary says in the page's language what a pending request asks for.
func (l *Lobby) summary(p *pending, lang string) string {
	switch p.kind {
	case KindWithdraw:
		return T(lang, "summary.withdraw", groupRef(p.ref))
	case KindPartnerReport:
		return T(lang, "summary.partner", len(p.entries))
	}
	_, entry, _ := strings.Cut(p.entries[0], "\x00")
	title := ""
	if _, e := l.findEntry(entry); e != nil {
		title = titleOf(e.Titles, lang)
	}
	if p.kind == KindDataProtection {
		return T(lang, "summary.data_protection", title)
	}
	return title
}

// ConfirmLink completes a pending check through the mailed link: a POST from the link page's button, in any browser
// (point 44); a GET never completes anything.
func (l *Lobby) ConfirmLink(token []byte) (Done, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sid, p, dataKey := l.linkPending(token)
	if p == nil {
		return Done{}, refuse("no_pending", "this link is past its 15 minutes or was used; start again")
	}
	return l.complete(sid, dataKey, p, "link")
}

// attempt is the address a browser last typed, sealed under its session secret, for 15 minutes: the code page repeats
// it ("a code is on its way to ...") whether or not a mail went out, so the page tells nothing about routing or caps
// (point 28) and still lets people catch a typo. Memory only.
type attempt struct {
	sealed  []byte
	expires time.Time
}

func (l *Lobby) rememberAttempt(session []byte, addr string) {
	now := l.now()
	for k, a := range l.attempts {
		if now.After(a.expires) {
			delete(l.attempts, k)
		}
	}
	l.attempts[sessionID(session)] = &attempt{sealed: sealGCM(pendingKey(session, "attempt"), []byte(addr)),
		expires: now.Add(codeTTL)}
}

// Attempt is the address this browser typed last and until when its code works, if still within the 15 minutes.
func (l *Lobby) Attempt(session []byte) (string, time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(session) != 32 {
		return "", time.Time{}, false
	}
	a := l.attempts[sessionID(session)]
	if a == nil || l.now().After(a.expires) {
		return "", time.Time{}, false
	}
	b, err := openGCM(pendingKey(session, "attempt"), a.sealed)
	if err != nil {
		return "", time.Time{}, false
	}
	return string(b), a.expires, true
}

// doneFor holds a completed request for its browser for 30 minutes, so the done page has its own address (post,
// redirect, get): refresh, back and the language switch show it again instead of re-sending a spent code. The
// references stay out of the URL; the session cookie finds them.
type doneFor struct {
	d       Done
	expires time.Time
}

// RememberDone keeps d for the browser holding session.
func (l *Lobby) RememberDone(session []byte, d Done) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, v := range l.dones {
		if now.After(v.expires) {
			delete(l.dones, k)
		}
	}
	l.dones[sessionID(session)] = &doneFor{d: d, expires: now.Add(30 * time.Minute)}
}

// DoneFor is the browser's last completed request, if still kept.
func (l *Lobby) DoneFor(session []byte) (Done, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(session) != 32 {
		return Done{}, false
	}
	v := l.dones[sessionID(session)]
	if v == nil || l.now().After(v.expires) {
		return Done{}, false
	}
	return v.d, true
}

// Keep records what a done page may mail, and returns the single-use id its button carries.
func (l *Lobby) keep(addr string, refs []string, lang string) string {
	id := base64.RawURLEncoding.EncodeToString(randomToken())
	now := l.now()
	for k, v := range l.kept {
		if now.After(v.expires) {
			delete(l.kept, k)
		}
	}
	l.kept[sessionID([]byte(id))] = &kept{addr: addr, refs: refs, lang: lang, expires: now.Add(30 * time.Minute)}
	return id
}

// MailReferences mails a done page's references to the address it was confirmed for, once (point 46).
func (l *Lobby) MailReferences(keepID string) *Refusal {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := l.kept[sessionID([]byte(keepID))]
	if k == nil || l.now().After(k.expires) {
		return refuse("no_pending", "this page is too old to mail the reference; write it down instead")
	}
	delete(l.kept, sessionID([]byte(keepID)))
	if !l.count(3, "day", "refmail", k.addr) {
		return nil
	}
	if err := l.mailer.Send(k.addr, T(k.lang, "mail.ref.subject"), T(k.lang, "mail.ref.body", strings.Join(k.refs, "\n"))); err != nil {
		return refuse("mail", "the mail could not be sent; write the reference down instead")
	}
	return nil
}

func (l *Lobby) drop(sid string) {
	if p := l.pendings[sid]; p != nil {
		delete(l.links, p.linkID)
	}
	delete(l.pendings, sid)
}

// complete seals the request to each of its homes with the lobby's attestation and queues it (point 31). Copies of a
// partner report share nothing: each has its own reference and names only its own home.
// Done is a completed request: its references, and the single-use id that lets its page mail them (point 46).
type Done struct {
	Refs    []string
	Entries []string    // the entry each reference went to ("" for a withdrawal), for the page to name
	Dues    []time.Time // when each answer is due by its entry's signed wait (zero for none)
	Keep    string
	Kind    string
}

func (l *Lobby) complete(sid string, dataKey []byte, p *pending, method string) (Done, *Refusal) {
	defer l.drop(sid)
	payload, err := openGCM(dataKey, p.blob)
	if err != nil {
		return Done{}, refuse("no_pending", "start again")
	}
	inner, err := kccanon.Object(payload)
	if err != nil {
		return Done{}, refuse("no_pending", "start again")
	}
	fieldsBytes, _ := kccanon.Encode(inner["fields"])
	addr, _ := inner["address"].(string)
	if p.kind == KindWithdraw && !l.addrMatches(p.ref, addr) {
		// possession is proven now, so the answer may be plain: it tells the holder of this address only that it is
		// not the one the request came from (#27)
		return Done{}, refuse("not_your_request", "only the address the request was sent from can withdraw it")
	}
	type sealedOne struct {
		hs *HomeState
		q  *Queued
	}
	var made []sealedOne
	var refs []string
	next := map[*HomeState]int64{} // copies to one home in this request take consecutive sequence numbers
	var entryOf []string
	for _, te := range p.entries {
		home, entry, _ := strings.Cut(te, "\x00")
		hs := l.state.Homes[home]
		wait := int64(0)
		if entry != "" {
			_, e := l.findEntry(entry)
			if hs == nil || e == nil {
				return Done{}, refuse("no_entry", "an entry was withdrawn while you confirmed; start again")
			}
			wait = e.WaitDays
		}
		if hs == nil {
			return Done{}, refuse("no_entry", "start again")
		}
		ref := "r-" + hex.EncodeToString(randomToken()[:8])
		att, err := kccanon.Seal(l.key, map[string]any{"reference": ref, "kind": p.kind, "home": home, "entry": entry,
			"manifest_serial": hs.Serial, "enc_key_id": hs.EncKeyID, "address": inner["address"],
			"fields_digest": hex.EncodeToString(sha256Of(fieldsBytes)), "checked_at": stamp(l.now()),
			"sequence": hs.NextSeq + next[hs], "method": method, "wait_days": wait, "lang": p.lang},
			AttestFormat)
		if err != nil {
			return Done{}, refuse("internal", "the request could not be sealed")
		}
		plain, _ := kccanon.Encode(map[string]any{"attestation": att, "fields": inner["fields"]})
		env, err := kccanon.Encrypt(hs.EncKey, plain, "kc-lobby-request-v1|"+ref)
		if err != nil {
			return Done{}, refuse("internal", "the request could not be sealed")
		}
		envBytes, _ := kccanon.Encode(env)
		next[hs]++
		made = append(made, sealedOne{hs, &Queued{Ref: ref, Envelope: env, Digest: hex.EncodeToString(sha256Of(envBytes))}})
		refs = append(refs, ref)
		entryOf = append(entryOf, entry)
	}
	now := l.now()
	var dues []time.Time
	for i, m := range made { // queue only when every copy sealed
		m.q.Seq = m.hs.NextSeq
		m.hs.NextSeq++
		m.hs.Queue = append(m.hs.Queue, m.q)
		ri := &RefInfo{Home: m.hs.homeID, Entry: entryOf[i], Kind: p.kind, Sent: now, Keep: now.Add(maxKeep)}
		if p.kind != KindWithdraw && p.kind != KindRemind {
			ri.AddrTag = l.addrTag(m.q.Ref, addr)
		}
		if _, e := l.findEntry(entryOf[i]); e != nil && e.WaitDays > 0 {
			ri.Due = now.Add(time.Duration(e.WaitDays) * 24 * time.Hour)
		}
		if p.kind == KindDataProtection { // the legal time, not the entry's wait (GDPR article 12(3): one month)
			ri.Due = now.AddDate(0, 1, 0)
		}
		if !ri.Due.IsZero() {
			ri.Keep = ri.Due.Add(maxKeep)
		}
		l.state.Refs[m.q.Ref] = ri
		dues = append(dues, ri.Due)
	}
	if p.kind == KindRemind {
		if ri := l.state.Refs[p.ref]; ri != nil {
			ri.Reminded = now
		}
	}
	if r := l.save(); r != nil {
		for i := len(made) - 1; i >= 0; i-- {
			made[i].hs.Queue = made[i].hs.Queue[:len(made[i].hs.Queue)-1]
			made[i].hs.NextSeq--
		}
		return Done{}, r
	}
	l.metrics.Inc("requests_sealed_" + p.kind)
	return Done{Refs: refs, Entries: entryOf, Dues: dues, Keep: l.keep(addr, refs, p.lang), Kind: p.kind}, nil
}

// --- status --------------------------------------------------------------------------------------------------------

// PublishStatus stores a home's signed status for one of its references; the serial per reference only rises.
func (l *Lobby) PublishStatus(sealed any) (map[string]any, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	obj, home, r := l.signedCall(sealed, StatusFormat, "/home/status", "ref", "serial", "state", "who", "text",
		"next_deadline", "keep_until")
	if r != nil {
		return nil, r
	}
	ref, _ := obj["ref"].(string)
	if !refRe.MatchString(ref) || l.homeOfRef(ref) != home {
		return nil, refuse("unknown_ref", "no such reference for this home")
	}
	serial, ok := obj["serial"].(int64)
	if old := l.state.Statuses[ref]; !ok || serial < 1 || (old != nil && serial <= old.Serial) {
		return nil, refuse("stale", "a status serial is above the last one for this reference")
	}
	state, _ := obj["state"].(string)
	who, _ := obj["who"].(string)
	if !states[state] || !whos[who] {
		return nil, refuse("bad_fields", "a known state, and who acts next: you, organisation, sponsor or empty")
	}
	textIn, ok := obj["text"].(map[string]any)
	if !ok {
		return nil, refuse("bad_fields", "text is the home's words per language (en, nl, fr), possibly none")
	}
	text := map[string]string{}
	for lang, x := range textIn {
		s, ok := x.(string)
		if !ok || !langs[lang] || len(s) > 300 || !plainText(s) {
			return nil, refuse("bad_fields", "a status text is at most 300 characters of plain text, in en, nl or fr")
		}
		text[lang] = s
	}
	at, _ := parseTime(obj["at"])
	deadline, _ := obj["next_deadline"].(string)
	if deadline != "" {
		if _, rr := parseTime(deadline); rr != nil {
			return nil, rr
		}
	}
	keep, rr := parseTime(obj["keep_until"])
	if rr != nil {
		return nil, rr
	}
	if keep.Before(at) || keep.Sub(at) > maxKeep {
		return nil, refuse("bad_fields", "keep_until lies within 180 days of the status")
	}
	l.state.Statuses[ref] = &Status{Home: home, Serial: serial, At: at, State: state, Who: who, Text: text,
		NextDeadline: deadline, KeepUntil: keep}
	if r := l.save(); r != nil {
		return nil, r
	}
	return l.answer("status", map[string]any{"home": home, "nonce": obj["nonce"], "ref": ref, "serial": serial}), nil
}

// Follow is what the status page shows for a reference: the home's last status, and what the lobby saw itself.
type Follow struct {
	St        *Status
	RI        *RefInfo
	CanRemind bool
}

// FollowQuiet is FollowRef without counting a lookup: for the done page, which shows the browser's own request.
func (l *Lobby) FollowQuiet(ref string) *Follow {
	l.mu.Lock()
	defer l.mu.Unlock()
	ri := l.state.Refs[ref]
	if ri == nil {
		return nil
	}
	c := *ri
	f := &Follow{RI: &c}
	if s := l.state.Statuses[ref]; s != nil {
		cs := *s
		f.St = &cs
	}
	return f
}

// FollowRef is the status page's view of a reference: nil for one the lobby does not know. A reference is a 64-bit
// random secret only its requester holds, and lookups are capped per network, so showing that one exists tells a
// guesser nothing it could reach (point 49 replaces point 45's identical page for unknown references).
func (l *Lobby) FollowRef(ref, network string) (*Follow, *Refusal) {
	st, r := l.StatusOf(ref, network)
	if r != nil {
		return nil, r
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, ri := range l.state.Refs {
		if now.After(ri.Keep) {
			delete(l.state.Refs, k)
		}
	}
	ri := l.state.Refs[ref]
	if ri == nil && st == nil {
		return nil, nil
	}
	f := &Follow{St: st}
	if ri != nil {
		c := *ri
		f.RI = &c
		f.CanRemind = (c.Kind == KindAccess || c.Kind == KindDataProtection || c.Kind == KindPartnerReport) &&
			l.canRemind(ref, ri) == nil
	}
	return f, nil
}

// StatusOf is the home's last status for a reference, or nil.
func (l *Lobby) StatusOf(ref, network string) (*Status, *Refusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.count(60, "hour", "status", network) {
		return nil, refuse("busy", "too many lookups from your network; try again in an hour")
	}
	now := l.now()
	for k, s := range l.state.Statuses {
		if now.After(s.KeepUntil) {
			delete(l.state.Statuses, k)
		}
	}
	s := l.state.Statuses[ref]
	if s == nil {
		return nil, nil
	}
	c := *s
	return &c, nil
}

// addrTag is the keyed tag of the address that confirmed a reference: derived from the routing key, a secret of its own
// that survives a rollover of the lobby's signing key (review L7), so the state file alone does not let anyone test
// guessed addresses against it.
func (l *Lobby) addrTag(ref, addr string) string {
	k := mac(l.verifier.RoutingKey, "kc-lobby-address-tag-v2")
	return hex.EncodeToString(mac(k, ref, strings.ToLower(addr)))
}

// addrTagV1 is the tag of references made before L7, keyed with the signing seed; still accepted under the key that
// made them, so a reference open across the change keeps its withdrawal.
func (l *Lobby) addrTagV1(ref, addr string) string {
	k := mac(l.key.Seed(), "kc-lobby-address-tag-v1")
	return hex.EncodeToString(mac(k, ref, strings.ToLower(addr)))
}

// addrMatches says whether addr may act on ref: true when the reference carries no tag (made before #27; its home
// compares the addresses, point 40) and when the tag is this address's.
func (l *Lobby) addrMatches(ref, addr string) bool {
	ri := l.state.Refs[ref]
	if ri == nil || ri.AddrTag == "" {
		return true
	}
	return hmac.Equal([]byte(ri.AddrTag), []byte(l.addrTag(ref, addr))) ||
		hmac.Equal([]byte(ri.AddrTag), []byte(l.addrTagV1(ref, addr)))
}

// mac is an HMAC over length-prefixed parts, so no two part lists give the same input.
func mac(key []byte, parts ...string) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		m.Write(n[:])
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}
