package xresp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nathan77886/xkit/xctx"
	"github.com/nathan77886/xkit/xerr"
)

func TestWriteJSONAlwaysEmitsCodeZero(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(xctx.WithRequestID(req.Context(), "req-7"))
	rec := httptest.NewRecorder()

	WriteJSON(rec, req, map[string]string{"hello": "world"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"code":0`) {
		t.Fatalf("expected explicit code:0 in %s", body)
	}
	var env Envelope[map[string]string]
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if env.Code != 0 || env.RequestID != "req-7" || env.Data["hello"] != "world" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestWriteError(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	WriteError(rec, req, xerr.PermissionDenied("forbidden"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rec.Code)
	}
	var env Envelope[any]
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if env.Code != xerr.CodePermissionDenied || env.Message != "forbidden" {
		t.Fatalf("unexpected error envelope: %+v", env)
	}
}
