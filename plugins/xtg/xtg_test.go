package xtg_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nathan77886/xkit/plugins/xtg"
	"github.com/nathan77886/xkit/xcrypto"
)

func signInitData(params map[string]string, botToken string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	v := url.Values{}
	for _, k := range keys {
		lines = append(lines, k+"="+params[k])
		v.Set(k, params[k])
	}
	sec := hmac.New(sha256.New, []byte("WebAppData"))
	_, _ = sec.Write([]byte(botToken))
	mac := hmac.New(sha256.New, sec.Sum(nil))
	_, _ = mac.Write([]byte(strings.Join(lines, "\n")))
	v.Set("hash", hex.EncodeToString(mac.Sum(nil)))
	return v.Encode()
}

func TestInitDataAndWebhookSecret(t *testing.T) {
	now := time.Unix(1700000100, 0).UTC()
	botToken := "123456:ABC-DEF"
	raw := signInitData(map[string]string{
		"auth_date": strconv.FormatInt(now.Add(-10*time.Second).Unix(), 10),
		"query_id":  "q1",
		"user":      `{"id":42}`,
	}, botToken)

	vals, err := xtg.ValidateInitData(raw, botToken, now, time.Minute)
	if err != nil || vals.Get("query_id") != "q1" {
		t.Fatalf("ValidateInitData failed: %v", err)
	}
	if _, err := xtg.ValidateInitData(raw, "wrong-token", now, time.Minute); !errors.Is(err, xtg.ErrInvalidInitData) {
		t.Fatalf("expected ErrInvalidInitData, got %v", err)
	}
	if _, err := xtg.ValidateInitData(raw, botToken, now.Add(5*time.Minute), time.Minute); !errors.Is(err, xtg.ErrExpiredInitData) {
		t.Fatalf("expected ErrExpiredInitData, got %v", err)
	}

	if !xtg.VerifyWebhookSecret("sec-123", "sec-123") || xtg.VerifyWebhookSecret("sec-123", "other") {
		t.Fatalf("VerifyWebhookSecret failed")
	}
}

type fakeEditor struct {
	called string
	err    error
}

func (f *fakeEditor) EditText(context.Context, int64, int64, string, [][]xtg.Button) error {
	f.called = "EditText"
	return f.err
}
func (f *fakeEditor) EditCaption(context.Context, int64, int64, string, [][]xtg.Button) error {
	f.called = "EditCaption"
	return f.err
}
func (f *fakeEditor) EditMedia(context.Context, int64, int64, string, string, [][]xtg.Button) error {
	f.called = "EditMedia"
	return f.err
}
func (f *fakeEditor) DeleteAndSend(context.Context, int64, int64, string, string, [][]xtg.Button) error {
	f.called = "DeleteAndSend"
	return f.err
}

func TestRegistryCallbackBudgetEditInPlaceAndBotPool(t *testing.T) {
	codec := xtg.NewCallbackCodec(":")
	reg := xtg.NewRegistry(codec)

	var handled bool
	if err := reg.HandleCallback("menu", func(_ context.Context, _ xtg.Update) error {
		handled = true
		return nil
	}, "1234567890", "page_99"); err != nil {
		t.Fatalf("HandleCallback: %v", err)
	}
	if err := reg.ValidateRoutes(); err != nil {
		t.Fatalf("ValidateRoutes: %v", err)
	}

	// Exceeding 64-byte budget must fail ValidateRoutes.
	reg.DeclareCallbackSpec(xtg.CallbackSpec{
		Route:           "menu",
		MaxSampleParams: []string{strings.Repeat("x", 65)},
	})
	if err := reg.ValidateRoutes(); !errors.Is(err, xtg.ErrCallbackTooLong) {
		t.Fatalf("expected ErrCallbackTooLong, got %v", err)
	}

	if err := reg.DispatchCallback(context.Background(), xtg.Update{CallbackData: "menu:123"}); err != nil || !handled {
		t.Fatalf("DispatchCallback: handled=%v err=%v", handled, err)
	}

	// EditInPlace treats "message is not modified" as nil.
	ed := &fakeEditor{err: errors.New("Bad Request: message is not modified")}
	if err := xtg.EditInPlace(context.Background(), ed, xtg.EditTarget{ChatID: 1, MessageID: 2, Text: "same"}); err != nil {
		t.Fatalf("expected idempotent nil, got %v", err)
	}

	// BotPool hot-reload with KeyRing decryption
	kr, err := xcrypto.NewKeyRing("v1", map[string][]byte{"v1": bytes.Repeat([]byte{0x33}, 32)})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	encTok, err := kr.Encrypt([]byte("999:SECRET"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pool := xtg.NewBotPool(kr)
	if err := pool.Reload([]xtg.BotConfig{{ID: "bot-a", EncryptedToken: encTok, WebhookSecret: "wh-1"}}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	cli, err := pool.Get("bot-a")
	if err != nil || cli.Token != "999:SECRET" || cli.WebhookSecret != "wh-1" {
		t.Fatalf("unexpected bot client: %+v err=%v", cli, err)
	}
}
