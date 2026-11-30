// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestThemeColoursAreCheckedAndTheTextShadeDerived(t *testing.T) {
	th, err := loadTheme(&Theme{Accent: "#1d8f7a", AccentDark: "#5fd1b8", Name: map[string]string{"en": "Acme visitors"}})
	if err != nil {
		t.Fatal(err)
	}
	if contrast(th.accentText, paperLight) < 4.5 || contrast(th.accentText, surfaceLt) < 4.5 {
		t.Errorf("derived text shade %s does not read", th.accentText)
	}
	if !strings.Contains(th.css(), "--accent:#1d8f7a") || th.lobbyName("nl") != "Acme visitors" {
		t.Errorf("theme: %s %s", th.css(), th.lobbyName("nl"))
	}
	for name, bad := range map[string]*Theme{
		"too pale on light": {Accent: "#ffd8a8"},
		"too dark on dark":  {AccentDark: "#3a2a10"},
		"not a colour":      {Accent: "orange"},
		"a personal help":   {HelpContact: "jan.peeters@example.org"},
		"a long name":       {Name: map[string]string{"en": strings.Repeat("x", 61)}},
		"an unknown lang":   {Name: map[string]string{"de": "Besucher"}},
	} {
		if _, err := loadTheme(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := loadTheme(&Theme{HelpContact: "help@acme.example"}); err != nil {
		t.Errorf("a role mailbox refused: %v", err)
	}
	dir := t.TempDir()
	svg := filepath.Join(dir, "logo.svg")
	os.WriteFile(svg, []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), 0o600)
	if _, err := loadTheme(&Theme{LogoFile: svg}); err == nil {
		t.Error("an SVG logo accepted")
	}
	png := filepath.Join(dir, "logo.png")
	os.WriteFile(png, append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...), 0o600)
	if th, err := loadTheme(&Theme{LogoFile: png}); err != nil || th.logoType != "image/png" {
		t.Errorf("a PNG logo: %v", err)
	}
}

func TestTheDefaultThemeIsKeyClerksAndPassesItsOwnChecks(t *testing.T) {
	th := mustTheme(nil)
	if th.accent != "#c85d16" || th.accentDk != "#f0954f" || th.lobbyName("fr") != T("fr", "site.name") {
		t.Fatalf("default theme: %+v", th)
	}
}
