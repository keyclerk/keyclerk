// SPDX-License-Identifier: EUPL-1.2

package kccanon

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
)

var (
	signatureHex = regexp.MustCompile(`^[0-9a-f]{128}$`)
	publicHex    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// KeyID is edge.key_id: the first 16 hex characters of the SHA-256 of the raw public key.
func KeyID(pubHex string) string {
	raw, _ := hex.DecodeString(pubHex)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:16]
}

// PublicHex is edge.public_hex.
func PublicHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

// Seal is edge.seal: {"bytes": base64 of the canonical object with format and key_id added, "signature": hex,
// "key": hex, "key_id"}.
func Seal(key ed25519.PrivateKey, obj map[string]any, format string) (map[string]any, error) {
	pub := PublicHex(key)
	body := map[string]any{}
	for k, v := range obj {
		body[k] = v
	}
	body["format"], body["key_id"] = format, KeyID(pub)
	raw, err := Encode(body)
	if err != nil {
		return nil, err
	}
	return map[string]any{"bytes": base64.StdEncoding.EncodeToString(raw),
		"signature": hex.EncodeToString(ed25519.Sign(key, raw)), "key": pub, "key_id": KeyID(pub)}, nil
}

// Unseal is edge.unseal: the object inside signed bytes, or an error, for the pinned key and format only. The checks
// and their order follow Python's, so both refuse the same inputs.
func Unseal(sealed any, pinnedHex, format string) (map[string]any, error) {
	s, ok := sealed.(map[string]any)
	if !ok || s["key"] != pinnedHex {
		return nil, errors.New("a wrong signer: not the pinned key")
	}
	if !KeysAre(s, "bytes", "signature", "key", "key_id") {
		return nil, errors.New("a sealed object is exactly {bytes, signature, key, key_id}")
	}
	if !publicHex.MatchString(pinnedHex) {
		return nil, errors.New("an Ed25519 public key is 64 lower-case hex characters")
	}
	if s["key_id"] != KeyID(pinnedHex) {
		return nil, errors.New("the sealed object's key_id is not the pinned key's")
	}
	sig, ok1 := s["signature"].(string)
	b64, ok2 := s["bytes"].(string)
	if !ok1 || !ok2 || !signatureHex.MatchString(sig) {
		return nil, errors.New("a sealed object is {bytes: base64, signature: 128 lower-case hex, key, key_id}")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != b64 {
		return nil, errors.New("bytes: not canonical base64 (padding or trailing bits)")
	}
	pub, _ := hex.DecodeString(pinnedHex)
	sigRaw, _ := hex.DecodeString(sig)
	if !ed25519.Verify(ed25519.PublicKey(pub), raw, sigRaw) {
		return nil, errors.New("a wrong signer: the signature does not verify over the bytes")
	}
	obj, err := Object(raw)
	if err != nil {
		return nil, err
	}
	if obj["format"] != format || obj["key_id"] != KeyID(pinnedHex) {
		return nil, fmt.Errorf("not a %s signed by the pinned key", format)
	}
	return obj, nil
}
