// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // zones without the host's database (the image is an empty base)
)

// Theme is the deploying organisation's look (decision 0036 point 41): its lobby's name per language, its accent in
// light and dark, its logo and a help contact. Everything reaches the browser as /static/theme.css and /static/logo,
// so the strict content policy stays. Colours are checked, not trusted: an accent that cannot carry graphics on the
// page is refused, and the text shade is derived until it reads (capable by configuration, secure by default).
type Theme struct {
	Name          map[string]string `json:"name"`           // per language; the lobby's own name, never a home's
	Accent        string            `json:"accent"`         // #rrggbb on the light ground
	AccentDark    string            `json:"accent_dark"`    // #rrggbb on the dark ground
	LogoFile      string            `json:"logo_file"`      // PNG or WebP, at most 64 KB
	HelpContact   string            `json:"help_contact"`   // a role mailbox or an https page
	AuthorityName map[string]string `json:"authority_name"` // the data protection authority people can complain to
	AuthorityURL  string            `json:"authority_url"`  // its https page (for example the Belgian GBA/APD)
	TimeZone      string            `json:"time_zone"`      // for times on the page; default Europe/Brussels
}

// theme is the checked, ready form.
type theme struct {
	name                         map[string]string
	accent, accentText, accentDk string
	logo                         []byte
	logoType                     string
	help                         string
	authName                     map[string]string
	authURL                      string
	loc                          *time.Location
}

var (
	hexColour = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	roleMail  = regexp.MustCompile(`^(info|help|helpdesk|support|security|privacy|dpo|access|lobby|servicedesk|contact)@[a-z0-9.-]+\.[a-z]{2,}$`)
)

const (
	paperLight = "#f2f4f7"
	paperDark  = "#0f1420"
	surfaceLt  = "#ffffff"
)

func rgb(h string) (float64, float64, float64) {
	v, _ := strconv.ParseUint(strings.TrimPrefix(h, "#"), 16, 32)
	return float64(v>>16&255) / 255, float64(v>>8&255) / 255, float64(v&255) / 255
}

func lin(c float64) float64 {
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func luminance(h string) float64 {
	r, g, b := rgb(h)
	return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
}

// contrast is the WCAG 2 contrast ratio of two colours.
func contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// shade moves a colour towards black (f < 0) or white (f > 0) by |f| of the way.
func shade(h string, f float64) string {
	r, g, b := rgb(h)
	mix := func(c float64) int {
		if f < 0 {
			return int(math.Round(c * (1 + f) * 255))
		}
		return int(math.Round((c + (1-c)*f) * 255))
	}
	return fmt.Sprintf("#%02x%02x%02x", mix(r), mix(g), mix(b))
}

// readable returns the colour, shaded towards dark or light until it reaches ratio on ground.
func readable(h, ground string, ratio float64, darker bool) string {
	for i := 0; i <= 20; i++ {
		f := float64(i) / 20
		if darker {
			f = -f
		}
		c := shade(h, f)
		if contrast(c, ground) >= ratio {
			return c
		}
	}
	return h
}

var defaultTheme = Theme{Accent: "#c85d16", AccentDark: "#f0954f"} // KeyClerk palette B

// loadTheme checks a configured theme and fills what is missing from the KeyClerk palette.
func loadTheme(c *Theme) (*theme, error) {
	if c == nil {
		c = &Theme{}
	}
	t := &theme{name: map[string]string{}}
	acc, dark := c.Accent, c.AccentDark
	if acc == "" {
		acc = defaultTheme.Accent
	}
	if dark == "" {
		dark = defaultTheme.AccentDark
	}
	for _, x := range []string{acc, dark} {
		if !hexColour.MatchString(x) {
			return nil, fmt.Errorf("theme: %q is not a colour like #c85d16", x)
		}
	}
	acc, dark = strings.ToLower(acc), strings.ToLower(dark)
	if r := contrast(acc, paperLight); r < 3 {
		return nil, fmt.Errorf("theme: the accent %s has %.1f:1 on the light ground; graphics need 3:1 (pick a darker one)", acc, r)
	}
	if r := contrast(dark, paperDark); r < 4.5 {
		return nil, fmt.Errorf("theme: accent_dark %s has %.1f:1 on the dark ground; it carries text there and needs 4.5:1", dark, r)
	}
	t.accent, t.accentDk = acc, dark
	t.accentText = readable(acc, surfaceLt, 4.5, true) // links and small accent text on white and on the paper
	if contrast(t.accentText, paperLight) < 4.5 {
		t.accentText = readable(acc, paperLight, 4.5, true)
	}
	for l, n := range c.Name {
		if !langs[l] || len(n) < 1 || len(n) > 60 || !plainText(n) {
			return nil, errors.New("theme: name is a map of en, nl or fr to 1 to 60 characters of plain text")
		}
		t.name[l] = n
	}
	if c.LogoFile != "" {
		b, err := os.ReadFile(c.LogoFile)
		if err != nil {
			return nil, fmt.Errorf("theme: logo_file: %v", err)
		}
		switch {
		case len(b) > 64<<10:
			return nil, errors.New("theme: logo_file is at most 64 KB")
		case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
			t.logoType = "image/png"
		case len(b) > 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
			t.logoType = "image/webp"
		default:
			return nil, errors.New("theme: logo_file is a PNG or WebP image (never SVG: it can carry script)")
		}
		t.logo = b
	}
	if c.AuthorityURL != "" && (!strings.HasPrefix(c.AuthorityURL, "https://") || len(c.AuthorityURL) > 200 ||
		strings.ContainsAny(c.AuthorityURL, " \"'<>")) {
		return nil, errors.New("theme: authority_url is an https page")
	}
	tz := c.TimeZone
	if tz == "" {
		tz = "Europe/Brussels"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("theme: time_zone %q is not a known zone (like Europe/Brussels)", tz)
	}
	t.loc = loc
	t.authURL, t.authName = c.AuthorityURL, map[string]string{}
	for l, n := range c.AuthorityName {
		if !langs[l] || len(n) < 1 || len(n) > 120 || !plainText(n) {
			return nil, errors.New("theme: authority_name is a map of en, nl or fr to 1 to 120 characters of plain text")
		}
		t.authName[l] = n
	}
	if h := c.HelpContact; h != "" {
		if !roleMail.MatchString(h) && !(strings.HasPrefix(h, "https://") && len(h) < 200 && !strings.ContainsAny(h, " \"'<>")) {
			return nil, errors.New("theme: help_contact is a role mailbox (help@, support@, privacy@ and the like) or an https page")
		}
		t.help = h
	}
	return t, nil
}

func (t *theme) lobbyName(lang string) string {
	if n := titleOf(t.name, lang); n != "" {
		return n
	}
	return T(lang, "site.name")
}

func (t *theme) helpHref() string {
	if strings.HasPrefix(t.help, "https://") {
		return t.help
	}
	if t.help != "" {
		return "mailto:" + t.help
	}
	return ""
}

func (t *theme) css() string {
	return fmt.Sprintf(":root{--accent:%s;--link:%s}\n"+
		"@media (prefers-color-scheme:dark){:root{--accent:%s;--link:%s;--button:%s}}\n",
		t.accent, t.accentText, t.accentDk, t.accentDk, t.accentDk)
}

func (l *Lobby) themeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write([]byte(l.theme.css()))
}

func (l *Lobby) logoHandler(w http.ResponseWriter, r *http.Request) {
	if l.theme.logo == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", l.theme.logoType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Write(l.theme.logo)
}
