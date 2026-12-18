package xtg

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidInitData = errors.New("xtg: invalid initData signature")
	ErrExpiredInitData = errors.New("xtg: initData expired")
)

// ValidateInitData verifies Telegram Mini App initData in constant time
// per Telegram WebAppData HMAC-SHA256 specification.
func ValidateInitData(initData, botToken string, now time.Time, maxAge time.Duration) (url.Values, error) {
	if strings.TrimSpace(initData) == "" || strings.TrimSpace(botToken) == "" {
		return nil, ErrInvalidInitData
	}
	vals, err := url.ParseQuery(initData)
	if err != nil {
		return nil, ErrInvalidInitData
	}
	gotHashHex := strings.TrimSpace(vals.Get("hash"))
	if gotHashHex == "" {
		return nil, ErrInvalidInitData
	}
	gotHash, err := hex.DecodeString(gotHashHex)
	if err != nil {
		return nil, ErrInvalidInitData
	}

	if maxAge > 0 {
		authDateStr := vals.Get("auth_date")
		authUnix, err := strconv.ParseInt(authDateStr, 10, 64)
		if err != nil || authUnix <= 0 {
			return nil, ErrInvalidInitData
		}
		if now.IsZero() {
			now = time.Now().UTC()
		}
		age := now.Sub(time.Unix(authUnix, 0).UTC())
		if age > maxAge || age < -time.Minute {
			return nil, ErrExpiredInitData
		}
	}

	keys := make([]string, 0, len(vals))
	for k := range vals {
		if k == "hash" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+vals.Get(k))
	}
	dataCheckString := strings.Join(lines, "\n")

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	_, _ = secretMAC.Write([]byte(botToken))
	secretKey := secretMAC.Sum(nil)

	checkMAC := hmac.New(sha256.New, secretKey)
	_, _ = checkMAC.Write([]byte(dataCheckString))
	expectedHash := checkMAC.Sum(nil)

	if subtle.ConstantTimeCompare(gotHash, expectedHash) != 1 {
		return nil, ErrInvalidInitData
	}
	return vals, nil
}

// VerifyWebhookSecret verifies the X-Telegram-Bot-Api-Secret-Token header in constant time.
func VerifyWebhookSecret(headerToken, expectedSecret string) bool {
	if headerToken == "" || expectedSecret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(headerToken), []byte(expectedSecret)) == 1
}
