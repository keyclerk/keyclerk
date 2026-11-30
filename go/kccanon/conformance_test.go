// SPDX-License-Identifier: EUPL-1.2

package kccanon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The vectors Python wrote (tools/gen_lobby_conformance.py): Go must give the same answers.
type vectors struct {
	Canonical []struct {
		Name  string `json:"name"`
		Bytes string `json:"bytes"`
		OK    bool   `json:"ok"`
	} `json:"canonical"`
	Seal struct {
		SeedHex   string         `json:"seed_hex"`
		PublicHex string         `json:"public_hex"`
		KeyID     string         `json:"key_id"`
		Format    string         `json:"format"`
		Object    map[string]any `json:"object"`
		Sealed    map[string]any `json:"sealed"`
		Refusals  []struct {
			Name   string         `json:"name"`
			Sealed map[string]any `json:"sealed"`
			Pinned string         `json:"pinned"`
			Format string         `json:"format"`
		} `json:"refusals"`
	} `json:"seal"`
	Relay struct {
		HomePrivateHex string         `json:"home_private_hex"`
		HomePublic     string         `json:"home_public"`
		Envelope       map[string]any `json:"envelope"`
		PlaintextB64   string         `json:"plaintext_b64"`
		Refusals       []struct {
			Name          string         `json:"name"`
			Envelope      map[string]any `json:"envelope"`
			PythonAccepts bool           `json:"python_accepts"`
		} `json:"refusals"`
	} `json:"relay"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "conformance", "lobby-crypto.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// numbers decoded with UseNumber become json.Number; the format knows only int64
func plain(v any) any {
	switch x := v.(type) {
	case json.Number:
		n, _ := x.Int64()
		return n
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = plain(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plain(e)
		}
		return out
	}
	return v
}

func TestCanonicalGivesPythonsAnswers(t *testing.T) {
	for _, c := range load(t).Canonical {
		raw, _ := base64.StdEncoding.DecodeString(c.Bytes)
		_, err := Object(raw)
		if (err == nil) != c.OK {
			t.Errorf("%s: Python ok=%v, Go err=%v", c.Name, c.OK, err)
		}
	}
}

func TestSealIsByteForByteWhatPythonSeals(t *testing.T) {
	v := load(t).Seal
	seed, _ := hex.DecodeString(v.SeedHex)
	key := ed25519.NewKeyFromSeed(seed)
	if PublicHex(key) != v.PublicHex || KeyID(v.PublicHex) != v.KeyID {
		t.Fatalf("key or key id differ")
	}
	got, err := Seal(key, plain(v.Object).(map[string]any), v.Format)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"bytes", "signature", "key", "key_id"} {
		if got[k] != v.Sealed[k] {
			t.Errorf("%s: Go %v, Python %v", k, got[k], v.Sealed[k])
		}
	}
	if _, err := Unseal(v.Sealed, v.PublicHex, v.Format); err != nil {
		t.Errorf("Python's sealed object refused: %v", err)
	}
	for _, r := range v.Refusals {
		if _, err := Unseal(r.Sealed, r.Pinned, r.Format); err == nil {
			t.Errorf("%s: Python refuses, Go accepted", r.Name)
		}
	}
}

func TestRelayOpensPythonsEnvelopeAndRefusesWhatPythonRefuses(t *testing.T) {
	v := load(t).Relay
	priv, _ := hex.DecodeString(v.HomePrivateHex)
	want, _ := base64.StdEncoding.DecodeString(v.PlaintextB64)
	got, err := Decrypt(priv, v.Envelope)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Python's envelope: %v", err)
	}
	for _, r := range v.Refusals {
		if _, err := Decrypt(priv, r.Envelope); err == nil {
			t.Errorf("%s: Go accepted (Python accepts: %v); Go must be at least as strict", r.Name, r.PythonAccepts)
		}
	}
	env, err := Encrypt(v.HomePublic, []byte("from Go"), "kc-lobby-request-v1|r-go")
	if err != nil {
		t.Fatal(err)
	}
	if back, err := Decrypt(priv, env); err != nil || string(back) != "from Go" {
		t.Fatalf("round trip: %v", err)
	}
}

func TestEncodeRefusesWhatPythonCannotSign(t *testing.T) {
	for _, bad := range []any{map[string]any{"a": int64(-1)}, map[string]any{"a": int64(MaxSignedInt + 1)},
		map[string]any{"a": 1.5}, map[string]any{"a": string([]byte{0xff})}} {
		if _, err := Encode(bad); err == nil {
			t.Errorf("Encode accepted %v", bad)
		}
	}
}

func TestNonCanonicalAndLowOrderKeysAreRefused(t *testing.T) {
	good := load(t).Relay.HomePublic
	raw, _ := base64.RawURLEncoding.DecodeString(good)
	high := append([]byte{}, raw...)
	high[31] |= 0x80
	p := make([]byte, 32) // 2^255-19 itself
	p[0] = 0xed
	for i := 1; i < 31; i++ {
		p[i] = 0xff
	}
	p[31] = 0x7f
	one := make([]byte, 32) // u = 1 has low order
	one[0] = 1
	for name, k := range map[string][]byte{"high bit": high, "u = p": p, "zero": make([]byte, 32), "u = 1": one} {
		if CheckX25519Public(k) == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := Encrypt(base64.RawURLEncoding.EncodeToString(k), []byte("x"), "kc-lobby-request-v1|r"); err == nil {
			t.Errorf("%s: Encrypt sealed to it", name)
		}
	}
	if CheckX25519Public(raw) != nil {
		t.Errorf("the home's key refused")
	}
	for _, ctx := range []string{"", "with space", "é", string(make([]byte, 121))} {
		if checkContext(ctx) == nil {
			t.Errorf("context %q accepted", ctx)
		}
	}
}
