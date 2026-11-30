// SPDX-License-Identifier: EUPL-1.2

package kccanon

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// RelayFormat is keyclerk/relay.py FORMAT; MaxPlaintext its MAX_PLAINTEXT.
const (
	RelayFormat  = "kc-relay-v1"
	MaxPlaintext = 4096
)

var b64url = base64.RawURLEncoding.Strict()

func relayKey(shared, epk, rpk []byte, context string) ([]byte, error) {
	salt := append(append([]byte{}, epk...), rpk...)
	return hkdf.Key(sha256.New, shared, salt, RelayFormat+"|"+context, 32)
}

// Encrypt is relay.encrypt: plaintext sealed to an X25519 public key (base64url, 32 bytes), the context bound as
// associated data. A fresh ephemeral key and nonce each time.
func Encrypt(recipient string, plaintext []byte, context string) (map[string]any, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, errors.New("at most 4096 bytes")
	}
	if err := checkContext(context); err != nil {
		return nil, err
	}
	rpk, err := b64url.DecodeString(recipient)
	if err != nil {
		return nil, errors.New("an X25519 public key is base64url")
	}
	if err := CheckX25519Public(rpk); err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(rpk)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(pub) // refuses a low-order point (an all-zero shared secret)
	if err != nil {
		return nil, err
	}
	epk := eph.PublicKey().Bytes()
	key, err := relayKey(shared, epk, rpk, context)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct, err := seal(key, nonce, plaintext, []byte(context))
	if err != nil {
		return nil, err
	}
	return map[string]any{"format": RelayFormat, "epk": b64url.EncodeToString(epk),
		"nonce": b64url.EncodeToString(nonce), "ct": b64url.EncodeToString(ct), "context": context}, nil
}

// CheckEnvelope is relay.check, stricter on base64url: unpadded and canonical only.
func CheckEnvelope(env map[string]any) error {
	if !KeysAre(env, "format", "epk", "nonce", "ct", "context") {
		return errors.New("an envelope has exactly format, epk, nonce, ct and context")
	}
	if env["format"] != RelayFormat {
		return errors.New("format kc-relay-v1 only")
	}
	epk, err1 := field(env, "epk")
	nonce, err2 := field(env, "nonce")
	if err1 != nil || err2 != nil || len(epk) != 32 || len(nonce) != 12 {
		return errors.New("epk is 32 bytes and nonce 12")
	}
	ct, err := field(env, "ct")
	if err != nil || len(ct) <= 16 || len(ct) > MaxPlaintext+16 {
		return errors.New("a ciphertext is between 1 and 4096 bytes plus its tag")
	}
	ctx, _ := env["context"].(string)
	return checkContext(ctx)
}

// Decrypt is relay.decrypt: what a home does with a request the lobby sealed to it.
func Decrypt(private []byte, env map[string]any) ([]byte, error) {
	if err := CheckEnvelope(env); err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	epk, _ := field(env, "epk")
	if err := CheckX25519Public(epk); err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(epk)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	ctx := env["context"].(string)
	key, err := relayKey(shared, epk, priv.PublicKey().Bytes(), ctx)
	if err != nil {
		return nil, err
	}
	nonce, _ := field(env, "nonce")
	ct, _ := field(env, "ct")
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, []byte(ctx))
}

func seal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func field(env map[string]any, k string) ([]byte, error) {
	s, ok := env[k].(string)
	if !ok || len(s) > 16384 {
		return nil, errors.New("not base64url text")
	}
	return b64url.DecodeString(s)
}

// checkContext: 1 to 120 bytes of visible ASCII (0x21 to 0x7E). Stricter than relay.check (Python's isprintable and
// character count differ from any Go reading), so Go refuses everything Python refuses (lobby adversarial review 5e).
func checkContext(ctx string) error {
	if len(ctx) < 1 || len(ctx) > 120 {
		return errors.New("a context is 1 to 120 visible ASCII characters")
	}
	for i := 0; i < len(ctx); i++ {
		if ctx[i] < 0x21 || ctx[i] > 0x7e {
			return errors.New("a context is 1 to 120 visible ASCII characters")
		}
	}
	return nil
}

// probe is a fixed X25519 scalar: any low-order point times a clamped scalar is the all-zero point, which ECDH refuses.
var probe, _ = ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x5a}, 32))

// CheckX25519Public refuses what makes two parties derive different keys or none: not 32 bytes, the high bit set or
// a value at or above 2^255-19 (non-canonical: sender and receiver would hash different salts), and low-order points
// (lobby adversarial review 6).
func CheckX25519Public(b []byte) error {
	if len(b) != 32 {
		return errors.New("an X25519 public key is 32 bytes")
	}
	if b[31]&0x80 != 0 {
		return errors.New("an X25519 public key is canonical: the high bit is clear")
	}
	// u < p = 2^255 - 19, compared little-endian from the top byte
	p := [32]byte{0xed}
	for i := 1; i < 31; i++ {
		p[i] = 0xff
	}
	p[31] = 0x7f
	for i := 31; i >= 0; i-- {
		if b[i] != p[i] {
			if b[i] > p[i] {
				return errors.New("an X25519 public key is canonical: below 2^255-19")
			}
			break
		}
		if i == 0 {
			return errors.New("an X25519 public key is canonical: below 2^255-19")
		}
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return err
	}
	if _, err := probe.ECDH(pub); err != nil {
		return errors.New("an X25519 public key of low order")
	}
	return nil
}
