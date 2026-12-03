// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The requester's pages (decision 0036 points 41 to 47): languages in the path, a decision page and one details page,
// a waiting page, a link page that shows the whole request, a done page that helps keep the reference. No inline style
// or script; one same-origin stylesheet; everything works without JavaScript but the optional proof of work.

// P is what every page renders from.
type P struct {
	Lang, Path, Title, Error, Message, Page string
	Entries                                 []PublicEntry
	Entry                                   *PublicEntry
	Right, Ref, Keep, LinkPath              string
	Refs                                    []string
	Link                                    *LinkView
	St                                      *Status
	Pow                                     int
	Challenge                               string
	Name, Help                              string            // from the theme
	Kind                                    string            // done: which kind of request was sent
	Field                                   string            // the field a refusal is about, for the error summary's link
	SentTo, Until                           string            // code page: the address typed and when the code stops
	Single                                  bool              // details: the only listed entry (the choice was skipped)
	F                                       *Follow           // status: what the lobby and the home know
	FV                                      followView        // status: the same, worded for the page
	DueLabels                               []string          // done: when each answer is due
	Senders                                 string            // done: the domains the organisations' mail comes from
	RefLabels                               []string          // done: the entry each reference went to
	Form                                    map[string]string // what the person typed, given back on a refusal
	Logo                                    bool
	Step                                    int // 1 choose, 2 details, 3 code, 4 done; 0 for pages outside the flow
}

var steps = []string{"step.choose", "step.details", "step.code", "step.done"}

// pageZone is the organisation's time zone for times shown on pages (theme time_zone); UTC until a theme sets it.
var pageZone = time.UTC

var months = map[string][]string{
	"en": {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
	"nl": {"januari", "februari", "maart", "april", "mei", "juni", "juli", "augustus", "september", "oktober", "november", "december"},
	"fr": {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"},
}

// day writes a date as people read it in each language: 3 December 2026, 3 december 2026, 3 décembre 2026.
func day(lang string, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	t = t.In(pageZone)
	return fmt.Sprintf("%d %s %d", t.Day(), months[lang][t.Month()-1], t.Year())
}

// followView is the status page's timeline, already worded in the page's language.
type followView struct {
	What, Org, Team, Sent, Received, State, StateAt, Who, Text, Next, Due, Contact, ContactHref, AuthName, AuthURL string
	Summary                                                                                                        string
	Failed, Final, Overdue, CanRemind, DP, YouAct                                                                  bool
}

func (l *Lobby) followView(lang string, f *Follow) followView {
	v := followView{}
	if f == nil {
		return v
	}
	if ri := f.RI; ri != nil {
		if e := l.entryByID(ri.Entry); e != nil {
			v.What, v.Org = titleOf(e.Titles, lang), titleOf(e.Org, lang)
			if team := titleOf(e.Team, lang); team != "" {
				v.Org, v.Team = team+", "+v.Org, team
			}
		}
		if _, e := l.findEntryLocked(ri.Entry); e != nil && e.Contact != "" {
			v.Contact, v.ContactHref = e.Contact, e.Contact
			if !strings.HasPrefix(e.Contact, "https://") {
				v.ContactHref = "mailto:" + e.Contact
			}
		}
		v.Sent, v.Due = day(lang, ri.Sent), day(lang, ri.Due)
		if ri.Outcome == "failed" {
			v.Failed = true
		} else {
			v.Received = day(lang, ri.Received)
		}
		v.Overdue = !ri.Due.IsZero() && l.clock().After(ri.Due)
		v.CanRemind, v.DP = f.CanRemind, ri.Kind == KindDataProtection
	}
	if v.Org == "" {
		v.Org = T(lang, "follow.theorg")
	}
	if s := f.St; s != nil {
		v.State, v.StateAt, v.Text = T(lang, "state."+s.State), day(lang, s.At), titleOf(s.Text, lang)
		if s.Who != "" {
			v.Who = T(lang, "who."+s.Who)
		}
		if s.Who == "team" && v.Team != "" {
			v.Who = v.Team
		}
		if s.NextDeadline != "" {
			if t, err := time.Parse(time.RFC3339, s.NextDeadline); err == nil {
				v.Next = day(lang, t)
			}
		}
		v.Final = finalStates[s.State]
		if v.Final {
			v.Overdue = false
		}
		if v.Received == "" && !v.Failed { // a status from the home proves it has the request, acknowledged or not
			v.Received = v.StateAt
		}
		v.YouAct = s.Who == "you" && !v.Final
	}
	v.AuthName, v.AuthURL = titleOf(l.theme.authName, lang), l.theme.authURL
	switch {
	case v.Final:
		v.Summary = T(lang, "follow.sum.final", v.State, v.StateAt)
	case v.Overdue:
		v.Summary = T(lang, "follow.sum.late", v.Due)
	case v.Failed:
		v.Summary = T(lang, "follow.failed")
	case v.YouAct:
		what := v.Text
		if what == "" {
			what = v.State
		}
		v.Summary = T(lang, "follow.sum.you", what)
	case v.State != "" && v.Due != "":
		v.Summary = T(lang, "follow.sum.state", v.State, v.Due)
	case v.State != "":
		v.Summary = v.State + "."
	case v.Received != "" && v.Due != "":
		v.Summary = T(lang, "follow.sum.handled", v.Org, v.Due)
	case v.Received != "":
		v.Summary = T(lang, "follow.sum.handled.nodue", v.Org)
	case v.Due != "":
		v.Summary = T(lang, "follow.sum.waiting", v.Org, v.Due)
	default:
		v.Summary = T(lang, "follow.sum.waiting.nodue", v.Org)
	}
	return v
}

var pageStep = map[string]int{"choose": 1, "privacy": 1, "details": 2, "privacy-details": 2, "partner": 2, "code": 3,
	"done": 4}

var rights6 = []string{"access", "rectification", "erasure", "restriction", "objection", "portability"}

var digits = regexp.MustCompile(`\d+`)

func titleOf(m map[string]string, lang string) string {
	for _, l := range append([]string{lang}, langOrder...) {
		if s, ok := m[l]; ok {
			return s
		}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return m[keys[0]]
	}
	return ""
}

// owner names who answers for an entry, most specific first: "Media archive, Archive team, Acme Logistics"
// (decision 0036 point 50); the organisation alone when the entry names no application.
func owner(e any, lang string) string {
	var pe PublicEntry
	switch x := e.(type) {
	case PublicEntry:
		pe = x
	case *PublicEntry:
		if x == nil {
			return ""
		}
		pe = *x
	default:
		return ""
	}
	var parts []string
	for _, m := range []map[string]string{pe.App, pe.Team, pe.Org} {
		if s := titleOf(m, lang); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

// groupRef shows a reference as people read it back: r-0123 4567 89ab cdef.
func groupRef(ref string) string {
	s := strings.TrimPrefix(ref, "r-")
	var parts []string
	for len(s) > 4 {
		parts, s = append(parts, s[:4]), s[4:]
	}
	return "r-" + strings.Join(append(parts, s), " ")
}

var fieldLabel = map[string]string{"name": "details.name", "right": "privacy.right", "details": "privacy.details",
	"organisation": "partner.org", "report": "partner.report", "reference": "status.ref"}

var pages = template.Must(template.New("layout").Funcs(template.FuncMap{
	"t":       func(lang, key string, args ...any) string { return T(lang, key, args...) },
	"title":   titleOf,
	"group":   groupRef,
	"langs":   func() []string { return langOrder },
	"lname":   func(l string) string { return langNames[l] },
	"rights":  func() []string { return rights6 },
	"steps":   func() []string { return steps },
	"pair":    func(e PublicEntry, l string) map[string]any { return map[string]any{"E": e, "L": l} },
	"owner":   owner,
	"inc":     func(i int) int { return i + 1 },
	"stepKey": func(n int) string { return steps[n-1] },
	"flabel": func(k string) string {
		if s, ok := fieldLabel[k]; ok {
			return s
		}
		return k
	},
	"rightLabel": func(lang string, v any) string {
		s, _ := v.(string)
		if s == "" {
			return ""
		}
		return T(lang, "right."+s)
	},
}).Parse(`<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{if .Error}}{{t .Lang "error.prefix"}}{{end}}{{.Title}} - {{.Name}}</title>
<link rel="stylesheet" href="/static/lobby.css"><link rel="stylesheet" href="/static/theme.css"></head><body>
<a class="skip" href="#main">{{t .Lang "skip"}}</a>
<header class="bar"><svg class="rings" viewBox="0 0 120 60" width="60" height="30" aria-hidden="true" focusable="false"><circle class="ring-i" cx="40" cy="30" r="22" fill="none" stroke="currentColor" stroke-width="9"/><circle class="ring-a" cx="80" cy="30" r="22" fill="none" stroke="currentColor" stroke-width="9"/></svg>
<a class="site" href="/{{.Lang}}/">{{if .Logo}}<img class="logo" src="/static/logo" alt="" width="40" height="40">{{end}}<span>{{.Name}}</span></a>
<nav class="langs" aria-label="{{t .Lang "lang.label"}}">{{$p := .}}{{range langs}}{{if eq . $p.Lang}}<span aria-current="true" lang="{{.}}">{{lname .}}</span>{{else}}<a href="/{{.}}/{{$p.Path}}" lang="{{.}}" hreflang="{{.}}">{{lname .}}</a>{{end}} {{end}}</nav></header>
<main id="main">
{{if .Step}}<nav class="progress" aria-label="{{t .Lang "step.label"}}"><p class="step-now">{{t .Lang "step.of" .Step 4}}: {{t .Lang (stepKey .Step)}}</p>
<ol class="steps">{{range $i, $s := steps}}<li{{if eq (inc $i) $p.Step}} aria-current="step"{{else if lt (inc $i) $p.Step}} class="past"{{end}}>{{t $p.Lang $s}}</li>{{end}}</ol>
{{if lt .Step 4}}<p class="step-next">{{t .Lang (printf "step.next.%d" .Step)}}</p>{{end}}</nav>{{end}}
{{if .Error}}<div class="error" role="alert" aria-labelledby="error-title"><h2 id="error-title">{{t .Lang "error.summary"}}</h2>
<p>{{if .Field}}<a href="#{{.Field}}">{{.Error}}</a>{{else}}{{.Error}}{{end}}</p></div>{{end}}
{{if eq .Page "start"}}<h1 class="lead">{{.Title}}</h1><ul class="choices tags">
<li><a href="/{{.Lang}}/access">{{t .Lang "start.access"}}</a><span>{{t .Lang "start.access.hint"}}</span></li>
<li><a href="/{{.Lang}}/status">{{t .Lang "start.status"}}</a><span>{{t .Lang "start.status.hint"}}</span></li>
<li><a href="/{{.Lang}}/privacy">{{t .Lang "start.privacy"}}</a><span>{{t .Lang "start.privacy.hint"}}</span></li>
<li><a href="/{{.Lang}}/partner">{{t .Lang "start.partner"}}</a><span>{{t .Lang "start.partner.hint"}}</span></li></ul>{{end}}
{{if eq .Page "choose"}}<form method="post" action="/{{.Lang}}/access"><fieldset><legend><h1>{{.Title}}</h1></legend>
{{range .Entries}}<label class="row tag"><input type="radio" name="entry" value="{{.ID}}" required> {{template "entry" (pair . $p.Lang)}}</label>{{end}}
<label class="row tag"><input type="radio" name="entry" value="code" required> <span class="entry"><span>{{t .Lang "choose.code"}}</span><small class="org">{{t .Lang "choose.code.hint"}}</small></span></label>
</fieldset><button>{{t .Lang "continue"}}</button></form>{{end}}
{{if eq .Page "details"}}<form method="post" action="/{{.Lang}}/start"{{if .Pow}} data-pow="{{.Pow}}"{{end}}>{{template "pow" .}}
<h1>{{.Title}}</h1>{{if .Entry}}<p class="for">{{if .Entry.Logo}}<img class="entry-logo" src="/static/logo/{{.Entry.Logo}}" alt="" width="28" height="28"> {{end}}{{t .Lang "details.for" (title .Entry.Titles .Lang)}}{{with owner .Entry .Lang}}, {{.}}{{end}}</p>
<input type="hidden" name="entry" value="{{.Entry.ID}}">{{else}}<p class="for">{{t .Lang "details.for" (t .Lang "choose.code")}}</p>{{end}}
<label for="f_name">{{t .Lang "details.name"}} <span class="opt">{{t .Lang "optional"}}</span></label><input id="f_name" name="f_name" autocomplete="name" value="{{index .Form "f_name"}}">
<label for="address">{{t .Lang "details.email"}}</label><p class="hint" id="address-hint">{{t .Lang "details.email.hint"}}</p>
<input id="address" type="email" name="address" autocomplete="email" aria-describedby="address-hint{{if eq .Field "address"}} error-title{{end}}" value="{{index .Form "address"}}"{{if eq .Field "address"}} aria-invalid="true"{{end}} required>
{{if or (not .Entry) .Entry.Routed}}<label for="route">{{t .Lang "details.route"}}{{if .Entry}} <span class="opt">{{t .Lang "optional"}}</span>{{end}}</label><p class="hint" id="route-hint">{{t .Lang "details.route.hint"}}</p>
<input id="route" name="route" autocomplete="off" spellcheck="false" aria-describedby="route-hint" value="{{index .Form "route"}}"{{if not .Entry}} required{{end}}>{{end}}
{{if and .Entry .Entry.SendsFrom}}<p class="hint">{{t .Lang "details.sender" .Entry.SendsFrom}}</p>{{end}}
{{if .Entry}}<details><summary>{{t .Lang "details.notice"}}</summary><p><a href="{{.Entry.Notice}}">{{t .Lang "details.notice.link"}}</a></p></details>
{{if .Single}}<p><a href="/{{.Lang}}/access/code">{{t .Lang "choose.code"}}</a></p>{{end}}{{end}}
{{template "notify" .}}<p class="note">{{t .Lang "details.keep"}}</p><button>{{t .Lang "send.code"}}</button></form>{{end}}
{{if eq .Page "privacy"}}<form method="post" action="/{{.Lang}}/privacy"><h1>{{.Title}}</h1>
<fieldset><legend>{{t .Lang "privacy.title"}}</legend>{{range .Entries}}<label class="row tag"><input type="radio" name="entry" value="{{.ID}}" required> {{template "entry" (pair . $p.Lang)}}</label>{{end}}
<p class="hint">{{t .Lang "privacy.notlisted"}}</p></fieldset>
<fieldset><legend>{{t .Lang "privacy.right"}}</legend>{{range rights}}<label class="row"><input type="radio" name="f_right" value="{{.}}" required> <span>{{rightLabel $p.Lang .}}</span></label>{{end}}</fieldset>
<button>{{t .Lang "continue"}}</button></form>{{end}}
{{if eq .Page "privacy-details"}}<form method="post" action="/{{.Lang}}/start/data_protection"{{if .Pow}} data-pow="{{.Pow}}"{{end}}>{{template "pow" .}}
<h1>{{.Title}}</h1><p class="for">{{t .Lang "details.for" (title .Entry.Titles .Lang)}}: {{rightLabel .Lang .Right}}</p>
<input type="hidden" name="entry" value="{{.Entry.ID}}"><input type="hidden" name="f_right" value="{{.Right}}">
{{if eq .Right "access"}}<p class="note">{{t .Lang "privacy.proof"}}</p>{{end}}
<label for="f_details">{{t .Lang "privacy.details"}}</label><textarea id="f_details" name="f_details" maxlength="2000" rows="6">{{index .Form "f_details"}}</textarea>
<label for="address">{{t .Lang "details.email"}}</label><input id="address" type="email" name="address" autocomplete="email" value="{{index .Form "address"}}" required>
{{template "notify" .}}<button>{{t .Lang "send.code"}}</button></form>{{end}}
{{if eq .Page "partner"}}<form method="post" action="/{{.Lang}}/start/partner_report"{{if .Pow}} data-pow="{{.Pow}}"{{end}}>{{template "pow" .}}
<fieldset><legend><h1>{{.Title}}</h1></legend><p class="hint">{{t .Lang "partner.hint"}}</p>
{{range .Entries}}<label class="row tag"><input type="checkbox" name="entry" value="{{.ID}}"> {{template "entry" (pair . $p.Lang)}}</label>{{end}}</fieldset>
<label for="f_organisation">{{t .Lang "partner.org"}}</label><input id="f_organisation" name="f_organisation" autocomplete="organization" value="{{index .Form "f_organisation"}}" required>
<label for="f_report">{{t .Lang "partner.report"}}</label><p class="hint" id="report-hint">{{t .Lang "partner.report.hint"}}</p>
<textarea id="f_report" name="f_report" maxlength="2000" rows="6" aria-describedby="report-hint" required>{{index .Form "f_report"}}</textarea>
<label for="address">{{t .Lang "details.email"}}</label><input id="address" type="email" name="address" autocomplete="email" value="{{index .Form "address"}}" required>
{{template "notify" .}}<button>{{t .Lang "send.code"}}</button></form>{{end}}
{{if eq .Page "code"}}<h1>{{.Title}}</h1>{{if .SentTo}}<p>{{t .Lang "code.sent.to" .SentTo}}</p>
<p class="hint">{{t .Lang "code.until" .Until}} <a href="/{{.Lang}}/">{{t .Lang "code.wrongaddr"}}</a></p>{{else}}<p>{{t .Lang "code.sent"}}</p>{{end}}
<form method="post" action="/{{.Lang}}/confirm"><label for="code">{{t .Lang "code.label"}}</label><p class="hint" id="code-hint">{{t .Lang "code.hint"}}</p>
<input id="code" class="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="11" aria-describedby="code-hint{{if .Error}} error-title{{end}}"{{if .Error}} aria-invalid="true"{{end}} required>
<button>{{t .Lang "link.confirm"}}</button></form>
<details><summary>{{t .Lang "code.help"}}</summary><ul><li>{{t .Lang "code.help.1"}}</li><li>{{t .Lang "code.help.2"}}</li><li>{{t .Lang "code.help.route"}}</li><li>{{t .Lang "code.help.3"}}</li></ul>
<p><a href="/{{.Lang}}/">{{t .Lang "start.again"}}</a></p></details>
{{if not .SentTo}}<p class="hint">{{t .Lang "code.expiry"}}</p>{{end}}{{end}}
{{if eq .Page "link"}}<h1>{{.Title}}</h1><p>{{t .Lang "link.asked" .Link.Summary}}</p>
<dl class="facts"><dt>{{t .Lang "link.address"}}</dt><dd>{{.Link.Address}}</dd>{{range $k, $v := .Link.Fields}}<dt>{{t $p.Lang (flabel $k)}}</dt><dd>{{if eq $k "right"}}{{rightLabel $p.Lang $v}}{{else}}{{$v}}{{end}}</dd>{{end}}</dl>
<form method="post" action="{{.LinkPath}}"><button>{{t .Lang "link.confirm"}}</button></form>
<form method="post" action="{{.LinkPath}}/not-me"><button class="secondary">{{t .Lang "link.notme"}}</button></form>{{end}}
{{if eq .Page "done"}}<h1>{{t .Lang (printf "done.title.%s" .Kind)}}</h1><div class="ticket">
<p class="ticket-label">{{if gt (len .Refs) 1}}{{t .Lang "done.refs"}}{{else}}{{t .Lang "done.ref"}}{{end}}</p>
{{range $i, $r := .Refs}}<p class="ref">{{group $r}}</p>{{with index $p.RefLabels $i}}<p class="ref-for">{{.}}</p>{{end}}{{with index $p.DueLabels $i}}<p class="ref-for">{{t $p.Lang "done.due" .}}</p>{{end}}{{end}}</div>
{{if gt (len .Refs) 1}}<p>{{t .Lang "done.partner"}}</p>{{end}}
{{if .Senders}}<p>{{t .Lang "done.sender" .Senders}}</p>{{end}}
{{if gt (len .Refs) 1}}<p>{{t .Lang "done.keep.many"}}</p>{{else}}<p>{{t .Lang "done.keep"}}</p>{{end}}
{{if .Keep}}<form method="post" action="/{{.Lang}}/mail-reference"><input type="hidden" name="keep" value="{{.Keep}}"><button class="secondary">{{if gt (len .Refs) 1}}{{t .Lang "done.mail.many"}}{{else}}{{t .Lang "done.mail"}}{{end}}</button></form>{{end}}
<p class="hint">{{t .Lang "done.print"}} {{t .Lang "done.nobookmark"}}</p>
<h2>{{t .Lang "done.next"}}</h2>{{if .F}}{{with .FV}}<ol class="timeline">
<li class="done"><span class="when">{{.Sent}}</span><span class="what">{{t $p.Lang "follow.sent"}}</span></li>
<li class="now"><span class="when">{{t $p.Lang "follow.next"}}</span><span class="what">{{t $p.Lang "follow.notyet" .Org}}</span></li>
{{if .Due}}<li class="later"><span class="when">{{.Due}}</span><span class="what">{{t $p.Lang "follow.due"}}</span></li>{{end}}</ol>{{end}}
<p>{{t .Lang (printf "done.next.%s" .Kind)}}</p>{{else}}<p>{{t .Lang (printf "done.next.%s" .Kind)}}</p>{{end}}
{{if eq (len .Refs) 1}}<form method="post" action="/{{.Lang}}/status"><input type="hidden" name="ref" value="{{index .Refs 0}}"><button class="secondary">{{t .Lang "done.follow"}}</button></form>{{end}}{{end}}
{{if eq .Page "status"}}<h1>{{.Title}}</h1>
{{if .Ref}}<p class="for">{{t .Lang "status.ref"}}: <span class="ref-inline">{{group .Ref}}</span></p>
{{if .F}}{{with .FV}}<p class="summary" role="status">{{.Summary}}</p><div class="follow">{{if .What}}<p class="follow-what">{{.What}}</p>{{end}}
<ol class="timeline">
<li class="done"><span class="when">{{.Sent}}</span><span class="what">{{t $p.Lang "follow.sent"}}</span></li>
{{if .Received}}<li class="done"><span class="when">{{.Received}}</span><span class="what">{{t $p.Lang "follow.received" .Org}}</span></li>
{{else if .Failed}}<li class="bad"><span class="when">{{t $p.Lang "follow.now"}}</span><span class="what">{{t $p.Lang "follow.failed"}}</span></li>
{{else}}<li class="now"><span class="when">{{t $p.Lang "follow.now"}}</span><span class="what">{{t $p.Lang "follow.notyet" .Org}}</span></li>{{end}}
{{if .State}}<li class="{{if .Final}}done{{else}}now{{end}}"><span class="when">{{.StateAt}}</span><span class="what"><strong>{{.State}}</strong>{{if .Who}}<br>{{t $p.Lang "status.who"}}: {{.Who}}{{end}}{{if .Text}}<br><q>{{.Text}}</q>{{end}}{{if .Next}}<br>{{t $p.Lang "status.deadline"}}: {{.Next}}{{end}}</span></li>
{{else if .Received}}<li class="now"><span class="when">{{t $p.Lang "follow.now"}}</span><span class="what">{{t $p.Lang "follow.queued" .Org}}</span></li>{{end}}
{{if and .Due (not .Final)}}<li class="{{if .Overdue}}late{{else}}later{{end}}"><span class="when">{{.Due}}</span><span class="what">{{if .Overdue}}{{t $p.Lang "follow.overdue"}}{{else}}{{t $p.Lang "follow.due"}}{{end}}</span></li>{{end}}
</ol>
{{if .Overdue}}<div class="late-box"><h2>{{t $p.Lang "follow.late.title"}}</h2><p>{{t $p.Lang "follow.late.text"}}</p>
{{if .CanRemind}}<form method="post" action="/{{$p.Lang}}/start/remind"{{if $p.Pow}} data-pow="{{$p.Pow}}"{{end}}>{{template "pow" $p}}
<input type="hidden" name="ref" value="{{$p.Ref}}"><label for="raddress">{{t $p.Lang "details.email"}}</label>
<p class="hint">{{t $p.Lang "follow.remind.hint"}}</p><input id="raddress" type="email" name="address" autocomplete="email" required>
<button>{{t $p.Lang "follow.remind"}}</button></form>{{else}}<p class="hint">{{t $p.Lang "follow.remind.recent"}}</p>{{end}}
{{if .Contact}}<p>{{t $p.Lang "follow.contact"}} <a href="{{.ContactHref}}">{{.Contact}}</a></p>{{end}}
{{if .DP}}<p>{{t $p.Lang "follow.authority"}}{{if .AuthURL}} <a href="{{.AuthURL}}">{{.AuthName}}</a>{{end}}</p>{{end}}</div>{{end}}
</div>{{end}}
{{if not .FV.Final}}<details><summary>{{t .Lang "withdraw.title"}}</summary><form method="post" action="/{{.Lang}}/start/withdraw"{{if .Pow}} data-pow="{{.Pow}}"{{end}}>{{template "pow" .}}
<input type="hidden" name="ref" value="{{.Ref}}"><p>{{t .Lang "withdraw.text"}}</p>
<label for="address">{{t .Lang "details.email"}}</label><input id="address" type="email" name="address" autocomplete="email" required>
<button class="secondary">{{t .Lang "withdraw.send"}}</button></form></details>{{end}}
{{else}}<p role="status">{{t .Lang "follow.unknown"}}</p>{{end}}{{end}}
<form method="post" action="/{{.Lang}}/status"><label for="ref">{{if .Ref}}{{t .Lang "status.other"}}{{else}}{{t .Lang "status.ref"}}{{end}}</label><p class="hint" id="ref-hint">{{t .Lang "status.ref.hint"}}</p>
<input id="ref" class="code" name="ref" autocomplete="off" spellcheck="false" aria-describedby="ref-hint" required>
<button>{{t .Lang "status.show"}}</button></form>{{end}}
{{if eq .Page "message"}}<h1>{{.Title}}</h1>{{if .Message}}<p>{{.Message}}</p>{{end}}<p><a href="/{{.Lang}}/">{{t .Lang "start.again"}}</a></p>{{end}}
</main><footer class="foot">{{if .Help}}<a href="{{.Help}}">{{t .Lang "footer.help"}}</a>{{end}}<span>{{t .Lang "footer.made"}}</span></footer>
{{if .Pow}}<script src="/pow.js" defer></script>{{end}}
</body></html>
{{define "entry"}}<span class="entry">{{if .E.Logo}}<img class="entry-logo" src="/static/logo/{{.E.Logo}}" alt="" width="28" height="28">{{end}}<span>{{title .E.Titles .L}}</span>{{with owner .E .L}}<small class="org">{{.}}</small>{{end}}</span>{{end}}
{{define "notify"}}<label class="row check"><input type="checkbox" name="f_notify" value="yes"{{if eq (index .Form "f_notify") "yes"}} checked{{end}}> <span class="entry">{{t .Lang "notify.label"}}<small class="org">{{t .Lang "notify.hint"}}</small></span></label>{{end}}
{{define "pow"}}{{if .Pow}}<input type="hidden" name="pow_challenge" value="{{.Challenge}}"><input type="hidden" name="pow_nonce">{{end}}{{end}}`))

func (l *Lobby) page(w http.ResponseWriter, status int, p P) {
	secure(w)
	p.Name, p.Help, p.Logo, p.Step = l.theme.lobbyName(p.Lang), l.theme.helpHref(), l.theme.logo != nil, pageStep[p.Page]
	if l.theme.loc != nil {
		pageZone = l.theme.loc
	}

	csp := "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	if l.work != nil && l.work.Bits > 0 {
		p.Pow, p.Challenge = l.work.Bits, l.work.Challenge()
		csp = strings.Replace(csp, "style-src", "script-src 'self'; style-src", 1)
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	pages.Execute(w, p)
}

// refusalField is the form field a refusal is about, so the error summary can link to it.
func refusalField(code string) string {
	switch code {
	case "bad_address":
		return "address"
	case "wrong_code":
		return "code"
	}
	return ""
}

// refusalText is a refusal in the page's language, from its code (point 33); never the lobby's English prose.
func refusalText(lang string, r *Refusal) string {
	if r.Code == "wrong_code" {
		return T(lang, "refusal.wrong_code", digits.FindString(r.Text))
	}
	if _, ok := catalogue["en"]["refusal."+r.Code]; ok {
		return T(lang, "refusal."+r.Code)
	}
	return T(lang, "refusal.other")
}

// codePage adds the address this browser typed and the time its code stops working (the same text whether or not a
// mail went out: "if this is in order, a code is on its way to ...").
func (l *Lobby) codePage(r *http.Request, p P) P {
	if addr, until, ok := l.Attempt(existingSession(r)); ok {
		zone := time.UTC
		if l.theme.loc != nil {
			zone = l.theme.loc
		}
		p.SentTo, p.Until = addr, until.In(zone).Format("15:04")
	}
	return p
}

func (l *Lobby) entryByID(id string) *PublicEntry {
	for _, e := range l.Entries() {
		if e.ID == id {
			e := e
			return &e
		}
	}
	return nil
}

// Public serves requesters.
func (l *Lobby) Public(src ClientSource) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /static/lobby.css", cssHandler)
	mux.HandleFunc("GET /static/theme.css", l.themeHandler)
	mux.HandleFunc("GET /static/logo", l.logoHandler)
	if l.work != nil && l.work.Bits > 0 {
		mux.HandleFunc("GET /pow.js", powHandler)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Accept-Language")
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/"+pickLang(r)+"/", http.StatusSeeOther) // a relative Location: never the Host header
	})
	lang := func(h func(w http.ResponseWriter, r *http.Request, lg string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			lg := r.PathValue("lang")
			if !langs[lg] {
				http.NotFound(w, r)
				return
			}
			h(w, r, lg)
		}
	}
	posted := func(h func(w http.ResponseWriter, r *http.Request, lg string)) http.HandlerFunc {
		return lang(func(w http.ResponseWriter, r *http.Request, lg string) {
			if !l.form(w, r) {
				return
			}
			h(w, r, lg)
		})
	}
	mux.HandleFunc("GET /{lang}/{$}", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		l.page(w, 200, P{Lang: lg, Page: "start", Title: T(lg, "start.title")})
	}))

	// access: a decision page (skipped with one entry), then the details page
	mux.HandleFunc("GET /{lang}/access", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		es := l.Entries()
		if len(es) == 1 {
			l.page(w, 200, P{Lang: lg, Path: "access", Page: "details", Title: T(lg, "details.title"), Entry: &es[0],
				Single: true})
			return
		}
		l.page(w, 200, P{Lang: lg, Path: "access", Page: "choose", Title: T(lg, "choose.title"), Entries: es})
	}))
	mux.HandleFunc("GET /{lang}/access/code", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		l.page(w, 200, P{Lang: lg, Path: "access/code", Page: "details", Title: T(lg, "details.title")})
	}))
	mux.HandleFunc("GET /static/logo/{sha}", func(w http.ResponseWriter, r *http.Request) {
		lg, ok := l.LogoBySHA(r.PathValue("sha"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", lg.Type)
		w.Header().Set("Cache-Control", "public, max-age=86400, immutable") // named by its hash
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Write(lg.Data)
	})
	mux.HandleFunc("POST /{lang}/access", posted(func(w http.ResponseWriter, r *http.Request, lg string) {
		if r.PostFormValue("entry") == "code" {
			http.Redirect(w, r, "/"+lg+"/access/code", http.StatusSeeOther)
			return
		}
		e := l.entryByID(r.PostFormValue("entry"))
		if e == nil {
			l.page(w, 400, P{Lang: lg, Page: "choose", Title: T(lg, "choose.title"), Entries: l.Entries(),
				Error: T(lg, "choose.error")})
			return
		}
		http.Redirect(w, r, "/"+lg+"/access/"+e.ID, http.StatusSeeOther) // post, redirect, get
	}))
	mux.HandleFunc("GET /{lang}/access/{home}/{entry}", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		e := l.entryByID(r.PathValue("home") + "/" + r.PathValue("entry"))
		if e == nil {
			l.page(w, 404, P{Lang: lg, Page: "message", Title: T(lg, "start.again"), Error: T(lg, "refusal.no_entry")})
			return
		}
		l.page(w, 200, P{Lang: lg, Path: "access/" + e.ID, Page: "details", Title: T(lg, "details.title"), Entry: e})
	}))

	// data protection: choose the service and the right, then details
	mux.HandleFunc("GET /{lang}/privacy", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		l.page(w, 200, P{Lang: lg, Path: "privacy", Page: "privacy", Title: T(lg, "start.privacy"), Entries: l.Entries()})
	}))
	mux.HandleFunc("POST /{lang}/privacy", posted(func(w http.ResponseWriter, r *http.Request, lg string) {
		e, right := l.entryByID(r.PostFormValue("entry")), r.PostFormValue("f_right")
		if e == nil || !rights[right] {
			l.page(w, 400, P{Lang: lg, Page: "privacy", Title: T(lg, "start.privacy"), Entries: l.Entries(),
				Error: T(lg, "refusal.bad_fields")})
			return
		}
		http.Redirect(w, r, "/"+lg+"/privacy/"+e.ID+"/"+right, http.StatusSeeOther)
	}))
	mux.HandleFunc("GET /{lang}/privacy/{home}/{entry}/{right}", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		e, right := l.entryByID(r.PathValue("home")+"/"+r.PathValue("entry")), r.PathValue("right")
		if e == nil || !rights[right] {
			l.page(w, 404, P{Lang: lg, Page: "message", Title: T(lg, "start.again"), Error: T(lg, "refusal.no_entry")})
			return
		}
		l.page(w, 200, P{Lang: lg, Path: "privacy/" + e.ID + "/" + right, Page: "privacy-details",
			Title: T(lg, "details.title"), Entry: e, Right: right})
	}))
	mux.HandleFunc("GET /{lang}/partner", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		l.page(w, 200, P{Lang: lg, Path: "partner", Page: "partner", Title: T(lg, "partner.title"), Entries: l.Entries()})
	}))

	start := func(kind string) http.HandlerFunc {
		return posted(func(w http.ResponseWriter, r *http.Request, lg string) {
			form := map[string]string{}
			for _, k := range []string{"f_name", "address", "route", "f_details", "f_organisation", "f_report"} {
				form[k] = r.PostFormValue(k)
			}
			field := ""
			back := func(status int, msg string) { // the same page again, with the reason and what was typed
				switch kind {
				case KindAccess:
					e := l.entryByID(r.PostFormValue("entry")) // nil: access by invitation code
					l.page(w, status, P{Lang: lg, Page: "details", Title: T(lg, "details.title"), Entry: e, Error: msg, Form: form,
						Field: field})
					return
				case KindDataProtection:
					if e := l.entryByID(r.PostFormValue("entry")); e != nil {
						l.page(w, status, P{Lang: lg, Page: "privacy-details", Title: T(lg, "details.title"), Entry: e,
							Right: r.PostFormValue("f_right"), Error: msg, Form: form})
						return
					}
				case KindPartnerReport:
					l.page(w, status, P{Lang: lg, Page: "partner", Title: T(lg, "partner.title"), Entries: l.Entries(), Error: msg,
						Form: form})
					return
				case KindWithdraw:
					l.page(w, status, P{Lang: lg, Page: "status", Title: T(lg, "status.title"), Error: msg})
					return
				}
				l.page(w, status, P{Lang: lg, Page: "message", Title: T(lg, "start.title"), Message: msg})
			}
			if !l.work.Check(r.PostFormValue("pow_challenge"), r.PostFormValue("pow_nonce")) {
				l.metrics.Inc("refusals_work")
				back(400, T(lg, "work.needjs"))
				return
			}
			fields := map[string]string{}
			for k, vs := range r.PostForm {
				if strings.HasPrefix(k, "f_") && len(vs) == 1 && strings.TrimSpace(vs[0]) != "" {
					fields[strings.TrimPrefix(k, "f_")] = strings.TrimSpace(vs[0])
				}
			}
			rr := l.Start(StartRequest{Kind: kind, Entries: r.PostForm["entry"], Ref: normalRef(r.PostFormValue("ref")),
				Address: strings.TrimSpace(r.PostFormValue("address")), Route: strings.TrimSpace(r.PostFormValue("route")),
				Fields: fields, Session: l.session(w, r), Network: src.network(r), Lang: lg})
			if rr != nil {
				field = refusalField(rr.Code)
				back(l.refused(rr), refusalText(lg, rr))
				return
			}
			http.Redirect(w, r, "/"+lg+"/code", http.StatusSeeOther) // a refresh shows the page, never a new code
		})
	}
	mux.HandleFunc("GET /{lang}/code", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.page(w, 200, l.codePage(r, P{Lang: lg, Path: "code", Page: "code", Title: T(lg, "code.title")}))
	}))
	mux.HandleFunc("POST /{lang}/start", start(KindAccess))
	mux.HandleFunc("POST /{lang}/start/data_protection", start(KindDataProtection))
	mux.HandleFunc("POST /{lang}/start/partner_report", start(KindPartnerReport))
	mux.HandleFunc("POST /{lang}/start/withdraw", start(KindWithdraw))
	mux.HandleFunc("POST /{lang}/start/remind", start(KindRemind))

	showDone := func(w http.ResponseWriter, lg string, d Done) {
		labels := make([]string, len(d.Refs))
		for i, id := range d.Entries {
			if e := l.entryByID(id); e != nil {
				labels[i] = titleOf(e.Titles, lg)
				if o := owner(e, lg); o != "" {
					labels[i] += ", " + o
				}
			}
		}
		dues := make([]string, len(d.Refs))
		for i, due := range d.Dues {
			dues[i] = day(lg, due)
		}
		pd := P{Lang: lg, Path: "done", Page: "done", Title: T(lg, "done.title."+d.Kind), Refs: d.Refs,
			RefLabels: labels, DueLabels: dues, Keep: d.Keep, Kind: d.Kind, Senders: l.Senders(d.Entries)}
		if len(d.Refs) == 1 && d.Kind != KindWithdraw && d.Kind != KindRemind {
			if f := l.FollowQuiet(d.Refs[0]); f != nil {
				pd.F, pd.FV = f, l.followView(lg, f)
			}
		}
		l.page(w, 200, pd)
	}
	done := func(w http.ResponseWriter, r *http.Request, lg string, d Done) {
		l.RememberDone(l.session(w, r), d) // a link confirmed in another browser gets its own session here (a POST)
		http.Redirect(w, r, "/"+lg+"/done", http.StatusSeeOther)
	}
	mux.HandleFunc("GET /{lang}/done", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		d, ok := l.DoneFor(existingSession(r))
		if !ok {
			l.page(w, 200, P{Lang: lg, Page: "message", Title: T(lg, "done.gone.title"), Message: T(lg, "done.gone")})
			return
		}
		showDone(w, lg, d)
	}))
	mux.HandleFunc("POST /{lang}/confirm", posted(func(w http.ResponseWriter, r *http.Request, lg string) {
		d, rr := l.Confirm(l.session(w, r), strings.Join(strings.Fields(strings.ReplaceAll(r.PostFormValue("code"), "-", " ")), ""))
		if rr != nil {
			if rr.Code == "wrong_code" {
				l.page(w, l.refused(rr), l.codePage(r, P{Lang: lg, Path: "code", Page: "code", Title: T(lg, "code.title"),
					Error: refusalText(lg, rr), Field: "code"}))
				return
			}
			l.page(w, l.refused(rr), P{Lang: lg, Page: "message", Title: T(lg, "start.again"), Error: refusalText(lg, rr)})
			return
		}
		done(w, r, lg, d)
	}))
	mux.HandleFunc("GET /{lang}/l/{token}", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		token, ok := linkToken(r) // the link page neither reads nor sets the session cookie
		view, found := l.LinkSummary(token, lg)
		if !ok || !found {
			l.page(w, 404, P{Lang: lg, Page: "message", Title: T(lg, "link.invalid.title"), Message: T(lg, "link.invalid")})
			return
		}
		l.page(w, 200, P{Lang: lg, Page: "link", Title: T(lg, "link.title"), Link: &view, LinkPath: r.URL.Path})
	}))
	mux.HandleFunc("POST /{lang}/l/{token}", posted(func(w http.ResponseWriter, r *http.Request, lg string) {
		token, ok := linkToken(r)
		if !ok {
			l.page(w, 404, P{Lang: lg, Page: "message", Title: T(lg, "link.invalid.title"), Message: T(lg, "link.invalid")})
			return
		}
		d, rr := l.ConfirmLink(token)
		if rr != nil {
			l.page(w, l.refused(rr), P{Lang: lg, Page: "message", Title: T(lg, "link.invalid.title"), Message: T(lg, "link.invalid")})
			return
		}
		done(w, r, lg, d)
	}))
	mux.HandleFunc("POST /{lang}/l/{token}/not-me", posted(func(w http.ResponseWriter, r *http.Request, lg string) {
		if token, ok := linkToken(r); ok {
			l.NotMe(token)
		}
		l.page(w, 200, P{Lang: lg, Page: "message", Title: T(lg, "link.notme.title"), Message: T(lg, "link.notme.done")})
	}))
	mux.HandleFunc("POST /{lang}/mail-reference", posted(func(w http.ResponseWriter, r *http.Request, lg string) {
		if rr := l.MailReferences(r.PostFormValue("keep")); rr != nil {
			l.page(w, l.refused(rr), P{Lang: lg, Page: "message", Title: T(lg, "done.title"), Message: refusalText(lg, rr)})
			return
		}
		l.page(w, 200, P{Lang: lg, Page: "message", Title: T(lg, "done.title"), Message: T(lg, "done.mailed")})
	}))
	mux.HandleFunc("GET /{lang}/status", lang(func(w http.ResponseWriter, r *http.Request, lg string) {
		l.session(w, r)
		l.page(w, 200, P{Lang: lg, Path: "status", Page: "status", Title: T(lg, "status.title")})
	}))
	mux.HandleFunc("POST /{lang}/status", posted(func(w http.ResponseWriter, r *http.Request, lg string) {
		ref := normalRef(r.PostFormValue("ref"))
		if !refRe.MatchString(ref) {
			l.page(w, 400, P{Lang: lg, Page: "status", Title: T(lg, "status.title"), Error: T(lg, "status.format"), Field: "ref"})
			return
		}
		f, rr := l.FollowRef(ref, src.network(r))
		if rr != nil {
			l.page(w, l.refused(rr), P{Lang: lg, Page: "status", Title: T(lg, "status.title"), Error: refusalText(lg, rr)})
			return
		}
		l.page(w, 200, P{Lang: lg, Page: "status", Title: T(lg, "status.title"), F: f, FV: l.followView(lg, f), Ref: ref})
	}))
	return mux
}
