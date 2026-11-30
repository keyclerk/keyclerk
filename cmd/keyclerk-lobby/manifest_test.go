// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"keyclerk.invalid/kccanon"
)

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T) (ed25519.PrivateKey, *Verifier, map[string]any) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	enc, _ := ecdh.X25519().NewPrivateKey(bytesOf(7))
	raw := enc.PublicKey().Bytes()
	sum := sha256.Sum256(raw)
	pub := kccanon.PublicHex(key)
	v := &Verifier{Homes: map[string]Home{pub: {ID: "home-a", KeyHex: pub}}, LobbyKeyID: "lobbykey00000001",
		LobbyHost: "lobby.example.org", RoutingKey: []byte("k"), Now: func() time.Time { return now },
		HighestSeen: func(string) int64 { return 4 }}
	m := map[string]any{"home": "home-a", "lobby": "lobbykey00000001", "serial": int64(5), "at": "2026-11-28T12:00:00Z",
		"enc_key": base64.RawURLEncoding.EncodeToString(raw), "enc_key_id": hex.EncodeToString(sum[:])[:16],
		"entries": []any{map[string]any{"id": "visitors",
			"public": map[string]any{"titles": map[string]any{"en": "Visitors"}, "notice": "https://example.org/privacy",
				"broker_hosts": []any{"broker.example.org"}, "wait_days": int64(7),
				"organisation": map[string]any{"en": "Acme Logistics", "nl": "Acme Logistics"}, "listed": true},
			"routing": map[string]any{"kind": "organisation", "values": []any{"Partner NV"}}}}}
	return key, v, m
}

func bytesOf(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func sealed(t *testing.T, key ed25519.PrivateKey, m map[string]any) map[string]any {
	t.Helper()
	s, err := kccanon.Seal(key, m, ManifestFormat)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAManifestIsAcceptedAndItsRoutingKeptOnlyAsHashes(t *testing.T) {
	key, v, m := fixture(t)
	got, r := v.Verify(sealed(t, key, m))
	if r != nil {
		t.Fatal(r)
	}
	e := got.Entries[0]
	if e.ID != kccanon.KeyID(kccanon.PublicHex(key))+"/visitors" || len(e.RouteHashes) != 1 || e.RouteHashes[0] == "Partner NV" {
		t.Fatalf("entry %+v", e)
	}
	if got.Serial != 5 || len(got.Digest) != 64 {
		t.Fatalf("manifest %+v", got)
	}
}

func TestManifestRefusals(t *testing.T) {
	cases := map[string]struct {
		edit func(m map[string]any)
		code string
	}{
		"stale serial":     {func(m map[string]any) { m["serial"] = int64(4) }, "stale"},
		"another lobby":    {func(m map[string]any) { m["lobby"] = "other" }, "wrong_lobby"},
		"another home":     {func(m map[string]any) { m["home"] = "home-b" }, "wrong_home"},
		"old time":         {func(m map[string]any) { m["at"] = "2026-11-28T11:50:00Z" }, "not_fresh"},
		"an unknown field": {func(m map[string]any) { m["x"] = "y" }, "bad_fields"},
		"low-order key":    {func(m map[string]any) { m["enc_key"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }, "bad_key"},
		"wrong key id":     {func(m map[string]any) { m["enc_key_id"] = "0000000000000000" }, "bad_key"},
		"broker is the lobby": {func(m map[string]any) {
			entry(m)["public"].(map[string]any)["broker_hosts"] = []any{"lobby.example.org"}
		}, "broker_is_lobby"},
		"open with values": {func(m map[string]any) { entry(m)["routing"].(map[string]any)["kind"] = "open" }, "bad_fields"},
		"bidi in a title":  {func(m map[string]any) { entry(m)["public"].(map[string]any)["titles"] = map[string]any{"en": "a‮b"} }, "bad_fields"},
		"duplicate entry":  {func(m map[string]any) { m["entries"] = append(m["entries"].([]any), m["entries"].([]any)[0]) }, "bad_fields"},
	}
	for name, c := range cases {
		key, v, m := fixture(t)
		c.edit(m)
		if _, r := v.Verify(sealed(t, key, m)); r == nil || r.Code != c.code {
			t.Errorf("%s: got %v, want %s", name, r, c.code)
		}
	}
	key, v, m := fixture(t)
	other := ed25519.NewKeyFromSeed(bytesOf(9))
	if _, r := v.Verify(sealed(t, other, m)); r == nil || r.Code != "unknown_signer" {
		t.Errorf("unknown signer: %v", r)
	}
	_ = key
}

func entry(m map[string]any) map[string]any { return m["entries"].([]any)[0].(map[string]any) }

func TestStoreRefusesAnUnmarkedDirectoryAndWritesAtomically(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenStore(dir, false); err == nil {
		t.Fatal("an unmarked directory accepted")
	}
	os.WriteFile(filepath.Join(dir, ".persistent"), nil, 0o600)
	s, err := OpenStore(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(map[string]int{"serial": 5}); err != nil {
		t.Fatal(err)
	}
	var back map[string]int
	if err := s.Load(&back); err != nil || back["serial"] != 5 {
		t.Fatalf("load: %v %v", back, err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".lobby-state-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
