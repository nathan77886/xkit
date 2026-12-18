package xapp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

type stubModule struct {
	name     string
	startErr error
	stopErr  error
	events   *[]string
}

func (m *stubModule) Name() string { return m.name }
func (m *stubModule) Start(context.Context) error {
	*m.events = append(*m.events, "start:"+m.name)
	return m.startErr
}
func (m *stubModule) Stop(context.Context) error {
	*m.events = append(*m.events, "stop:"+m.name)
	return m.stopErr
}

func TestAppLifecycleAndReverseStop(t *testing.T) {
	var events []string
	app := New()
	if err := app.Register(
		&stubModule{name: "db", events: &events},
		&stubModule{name: "mq", events: &events},
		&stubModule{name: "http", events: &events},
	); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if err := app.Register(&stubModule{name: "db", events: &events}); err == nil {
		t.Fatalf("expected duplicate module error")
	}

	if err := app.Start(context.Background()); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if err := app.Stop(context.Background()); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	want := []string{"start:db", "start:mq", "start:http", "stop:http", "stop:mq", "stop:db"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events=%v, want %v", events, want)
	}
}

func TestAppRollbackOnPartialStartFailure(t *testing.T) {
	var events []string
	app := New()
	app.MustRegister(
		&stubModule{name: "m1", events: &events},
		&stubModule{name: "m2", events: &events},
		&stubModule{name: "m3", events: &events, startErr: errors.New("boom")},
	)

	if err := app.Start(context.Background()); err == nil {
		t.Fatalf("expected Start error")
	}
	want := []string{"start:m1", "start:m2", "start:m3", "stop:m2", "stop:m1"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events=%v, want %v", events, want)
	}
}

func TestAppHealthMux(t *testing.T) {
	var events []string
	app := New()
	app.MustRegister(&stubModule{name: "m1", events: &events})
	mux := app.HealthMux()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("livez status=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz before start status=%d", rec.Code)
	}

	if err := app.Start(context.Background()); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("readyz after start status=%d", rec.Code)
	}

	app.AddReadinessProbe(func(context.Context) error { return errors.New("down") })
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz with failing probe status=%d", rec.Code)
	}
}
