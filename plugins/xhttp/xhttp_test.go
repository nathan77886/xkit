package xhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nathan77886/xkit/plugins/xhttp"
	"github.com/nathan77886/xkit/plugins/xhttp/xadmin"
	"github.com/nathan77886/xkit/xctx"
	"github.com/nathan77886/xkit/xerr"
)

type createItemReq struct {
	Name   string   `json:"name" validate:"required" doc:"Item display name"`
	Tags   []string `json:"tags"`
	Amount int64    `json:"amount"`
}

func (r createItemReq) Validate() error {
	if r.Name == "" {
		return xerr.InvalidArgument("name is required")
	}
	return nil
}

type createItemResp struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func TestRegistryOpenAPIAndGuardChain(t *testing.T) {
	reg := xhttp.NewRegistry("Demo API", "1.0.0")

	// Empty GuardChain must fail-closed with 403.
	emptyGuard := xhttp.NewGuardChain()
	xhttp.Register(reg, xhttp.RouteSpec{
		Method:      http.MethodGet,
		Path:        "/v1/closed",
		Summary:     "Fail-closed endpoint",
		Middlewares: []xhttp.Middleware{emptyGuard.Middleware()},
	}, func(_ context.Context, _ struct{}) (map[string]bool, error) {
		return map[string]bool{"ok": true}, nil
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/closed", nil)
	req.Header.Set("X-Subject-ID", "spoofed")
	reg.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 fail-closed, got %d", rec.Code)
	}

	// Authenticated route with JWT + RBAC
	jwtMgr, err := xadmin.NewJWTManager([]byte("super-secret-signing-key-32bytes"), func(_ context.Context, sub string) (bool, error) {
		return sub == "admin-1", nil
	})
	if err != nil {
		t.Fatalf("NewJWTManager: %v", err)
	}
	tok, err := jwtMgr.Issue(xadmin.Claims{
		SubjectID: "admin-1",
		TenantID:  "t-1",
		Roles:     []string{"ops"},
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	authGuard := xhttp.NewGuardChain(func(r *http.Request) (xctx.Identity, error) {
		if r.Header.Get("X-Subject-ID") != "" {
			t.Errorf("untrusted X-Subject-ID header was not stripped")
		}
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		claims, vErr := jwtMgr.Verify(r.Context(), raw)
		if vErr != nil {
			return xctx.Identity{}, xerr.Unauthenticated("bad token")
		}
		return xctx.Identity{SubjectID: claims.SubjectID, TenantID: claims.TenantID, Roles: claims.Roles}, nil
	})

	rbac := xadmin.RequirePermission("items:create", func(_ context.Context, _ xctx.Identity) ([]string, error) {
		return []string{"items:create"}, nil
	})

	xhttp.Register(reg, xhttp.RouteSpec{
		Method:      http.MethodPost,
		Path:        "/v1/items",
		Summary:     "Create item",
		Tags:        []string{"items"},
		Permission:  "items:create",
		Middlewares: []xhttp.Middleware{authGuard.Middleware(), rbac},
	}, func(_ context.Context, in createItemReq) (createItemResp, error) {
		return createItemResp{ID: "it-1", Name: in.Name}, nil
	})

	body, _ := json.Marshal(createItemReq{Name: "Widget", Tags: []string{"a"}, Amount: 100})
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/v1/items", bytes.NewReader(body))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("X-Subject-ID", "spoofed-attacker")
	reg.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"code":0`) {
		t.Fatalf("unexpected response: %d %s", rec2.Code, rec2.Body.String())
	}

	yamlBytes, err := reg.ExportOpenAPIYAML()
	if err != nil {
		t.Fatalf("ExportOpenAPIYAML: %v", err)
	}
	yamlStr := string(yamlBytes)
	for _, want := range []string{"openapi: 3.0.3", "/v1/items", "createItemReq", "createItemResp", "x-permission: items:create"} {
		if !strings.Contains(yamlStr, want) {
			t.Fatalf("OpenAPI YAML missing %q:\n%s", want, yamlStr)
		}
	}
}

func TestTOTPAndAuditWriter(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	now := time.Unix(1700000000, 0).UTC()
	code, err := xadmin.GenerateTOTP(secret, now)
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	ok, err := xadmin.VerifyTOTP(secret, code, now.Add(25*time.Second))
	if err != nil || !ok {
		t.Fatalf("expected TOTP valid within +/-1 step, ok=%v err=%v", ok, err)
	}

	var mu sync.Mutex
	var flushed []xadmin.AuditEntry
	aw := xadmin.NewAuditWriter(func(_ context.Context, batch []xadmin.AuditEntry) error {
		mu.Lock()
		flushed = append(flushed, batch...)
		mu.Unlock()
		return nil
	}, 16, 2, 20*time.Millisecond)

	if err := aw.Start(context.Background()); err != nil {
		t.Fatalf("AuditWriter.Start: %v", err)
	}
	aw.Record(xadmin.AuditEntry{SubjectID: "admin-1", Action: "create", Resource: "item:1", Status: 200})
	aw.Record(xadmin.AuditEntry{SubjectID: "admin-1", Action: "delete", Resource: "item:2", Status: 200})
	if err := aw.Stop(context.Background()); err != nil {
		t.Fatalf("AuditWriter.Stop: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(flushed) != 2 {
		t.Fatalf("expected 2 flushed audit entries, got %d", len(flushed))
	}
}
