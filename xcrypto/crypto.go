package xcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	ErrInvalidKey       = errors.New("xcrypto: invalid key")
	ErrUnknownKeyID     = errors.New("xcrypto: unknown key id")
	ErrInvalidCipher    = errors.New("xcrypto: invalid ciphertext")
	ErrInvalidKeyLength = errors.New("xcrypto: key must be 32 bytes for AES-256-GCM")
)

// GenerateKeyHex returns n cryptographically random bytes encoded as lowercase hex.
func GenerateKeyHex(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("xcrypto: length must be positive")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("xcrypto: rand: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// SignHMACSHA256Hex computes lowercase hex HMAC-SHA256 over payload using secret.
func SignHMACSHA256Hex(secret, payload []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMACSHA256Hex verifies a hex-encoded HMAC-SHA256 signature in constant time.
func VerifyHMACSHA256Hex(secret, payload []byte, sigHex string) bool {
	got, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	expected := mac.Sum(nil)
	return subtle.ConstantTimeCompare(got, expected) == 1
}

// KeyRing manages versioned AES-256-GCM keys for seamless secret rotation.
// Ciphertexts are formatted as "<keyID>:<base64(nonce||ciphertext)>".
type KeyRing struct {
	activeID string
	aeads    map[string]cipher.AEAD
}

// NewKeyRing builds a KeyRing from raw 32-byte keys keyed by version ID (e.g. "v1", "v2").
func NewKeyRing(activeID string, keys map[string][]byte) (*KeyRing, error) {
	if strings.TrimSpace(activeID) == "" || strings.Contains(activeID, ":") {
		return nil, fmt.Errorf("%w: invalid activeID %q", ErrInvalidKey, activeID)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: empty key map", ErrInvalidKey)
	}
	if _, ok := keys[activeID]; !ok {
		return nil, fmt.Errorf("%w: activeID %q not in keys", ErrInvalidKey, activeID)
	}

	aeads := make(map[string]cipher.AEAD, len(keys))
	for id, raw := range keys {
		if strings.TrimSpace(id) == "" || strings.Contains(id, ":") {
			return nil, fmt.Errorf("%w: invalid key id %q", ErrInvalidKey, id)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("%w: key %q has %d bytes", ErrInvalidKeyLength, id, len(raw))
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, fmt.Errorf("xcrypto: aes cipher %q: %w", id, err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("xcrypto: gcm %q: %w", id, err)
		}
		aeads[id] = gcm
	}

	return &KeyRing{
		activeID: activeID,
		aeads:    aeads,
	}, nil
}

// Encrypt seals plaintext using the active key and prefixes the output with "<activeID>:".
func (k *KeyRing) Encrypt(plaintext []byte) (string, error) {
	if k == nil {
		return "", ErrInvalidKey
	}
	gcm, ok := k.aeads[k.activeID]
	if !ok {
		return "", ErrUnknownKeyID
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("xcrypto: nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return k.activeID + ":" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt parses the "<keyID>:" prefix and decrypts the ciphertext with the matching key.
func (k *KeyRing) Decrypt(token string) ([]byte, error) {
	if k == nil {
		return nil, ErrInvalidKey
	}
	keyID, encoded, ok := strings.Cut(token, ":")
	if !ok || keyID == "" || encoded == "" {
		return nil, ErrInvalidCipher
	}
	gcm, exists := k.aeads[keyID]
	if !exists {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, keyID)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCipher, err)
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return nil, ErrInvalidCipher
	}
	plaintext, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCipher, err)
	}
	return plaintext, nil
}
