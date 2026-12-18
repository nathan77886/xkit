package xoss_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nathan77886/xkit/plugins/xoss"
)

func TestClientPutGetDeleteAndPresign(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = raw
			mu.Unlock()
			w.Header().Set("ETag", `"etag-1"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodDelete:
			mu.Lock()
			delete(objects, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	cli, err := xoss.NewClient(ctx, xoss.Config{
		Endpoint:        srv.URL,
		Region:          "us-east-1",
		Bucket:          "demo-bucket",
		AccessKeyID:     "test-ak",
		SecretAccessKey: "test-sk",
		UsePathStyle:    true,
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	if err := cli.PutObject(ctx, "avatars/u1.txt", []byte("hello-s3"), "text/plain"); err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	got, err := cli.GetObject(ctx, "avatars/u1.txt")
	if err != nil || string(got) != "hello-s3" {
		t.Fatalf("GetObject: %q err=%v", got, err)
	}

	putURL, err := cli.PresignPut(ctx, "avatars/u2.txt", "text/plain", 5*time.Minute)
	if err != nil || !strings.Contains(putURL, "avatars/u2.txt") {
		t.Fatalf("PresignPut: %q err=%v", putURL, err)
	}
	getURL, err := cli.PresignGet(ctx, "avatars/u1.txt", 5*time.Minute)
	if err != nil || !strings.Contains(getURL, "avatars/u1.txt") {
		t.Fatalf("PresignGet: %q err=%v", getURL, err)
	}

	if err := cli.DeleteObject(ctx, "avatars/u1.txt"); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
}
