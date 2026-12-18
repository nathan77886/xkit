package xcrypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestHMACAndGenerateKey(t *testing.T) {
	hexKey, err := GenerateKeyHex(32)
	if err != nil {
		t.Fatalf("GenerateKeyHex: %v", err)
	}
	raw, err := hex.DecodeString(hexKey)
	if err != nil || len(raw) != 32 {
		t.Fatalf("unexpected key length: %d, err=%v", len(raw), err)
	}

	payload := []byte("hello-world")
	sig := SignHMACSHA256Hex(raw, payload)
	if !VerifyHMACSHA256Hex(raw, payload, sig) {
		t.Fatalf("expected valid HMAC")
	}
	if VerifyHMACSHA256Hex(raw, []byte("tampered"), sig) {
		t.Fatalf("expected invalid HMAC on tampered payload")
	}
	if VerifyHMACSHA256Hex(raw, payload, "not-hex") {
		t.Fatalf("expected invalid HMAC on bad hex")
	}
}

func TestKeyRingRotation(t *testing.T) {
	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)

	r1, err := NewKeyRing("v1", map[string][]byte{"v1": k1})
	if err != nil {
		t.Fatalf("NewKeyRing v1: %v", err)
	}
	ct1, err := r1.Encrypt([]byte("secret-v1"))
	if err != nil {
		t.Fatalf("Encrypt v1: %v", err)
	}
	if !strings.HasPrefix(ct1, "v1:") {
		t.Fatalf("expected v1: prefix, got %q", ct1)
	}

	// Rotate active key to v2 while keeping v1 for decryption.
	r2, err := NewKeyRing("v2", map[string][]byte{"v1": k1, "v2": k2})
	if err != nil {
		t.Fatalf("NewKeyRing v2: %v", err)
	}
	pt1, err := r2.Decrypt(ct1)
	if err != nil || string(pt1) != "secret-v1" {
		t.Fatalf("Decrypt old v1 ciphertext failed: pt=%q err=%v", pt1, err)
	}

	ct2, err := r2.Encrypt([]byte("secret-v2"))
	if err != nil || !strings.HasPrefix(ct2, "v2:") {
		t.Fatalf("Encrypt v2 failed: ct=%q err=%v", ct2, err)
	}
	pt2, err := r2.Decrypt(ct2)
	if err != nil || string(pt2) != "secret-v2" {
		t.Fatalf("Decrypt v2 failed: pt=%q err=%v", pt2, err)
	}

	if _, err := r1.Decrypt(ct2); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("expected ErrUnknownKeyID, got %v", err)
	}
}
