package xhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"github.com/nathan77886/xkit/xerr"
	"github.com/nathan77886/xkit/xresp"
)

// Validator is optionally implemented by request structs.
type Validator interface {
	Validate() error
}

// Middleware wraps an http.Handler.
type Middleware func(http.Handler) http.Handler

// RouteSpec describes a strongly-typed HTTP route and its OpenAPI metadata.
type RouteSpec struct {
	Method      string
	Path        string
	Summary     string
	Description string
	Tags        []string
	Permission  string
	Middlewares []Middleware
}

type routeEntry struct {
	spec     RouteSpec
	reqType  reflect.Type
	respType reflect.Type
}

// Registry mounts strongly-typed net/http handlers and exports deterministic
// OpenAPI 3.0.3 specs directly from Go request/response struct types.
type Registry struct {
	title   string
	version string
	mux     *http.ServeMux

	mu     sync.RWMutex
	routes []routeEntry
	seen   map[string]struct{}
}

// NewRegistry creates a new HTTP route registry.
func NewRegistry(title, version string) *Registry {
	if title == "" {
		title = "API"
	}
	if version == "" {
		version = "1.0.0"
	}
	return &Registry{
		title:   title,
		version: version,
		mux:     http.NewServeMux(),
		seen:    make(map[string]struct{}),
	}
}

// Handler returns the underlying http.Handler.
func (r *Registry) Handler() http.Handler {
	return r.mux
}

// Register binds a strongly-typed handler to spec.Method + spec.Path and records
// Req/Resp types for OpenAPI 3.0.3 export. Panics on duplicate method+path.
func Register[Req any, Resp any](reg *Registry, spec RouteSpec, fn func(ctx context.Context, req Req) (Resp, error)) {
	if reg == nil {
		panic("xhttp: nil registry")
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	path := strings.TrimSpace(spec.Path)
	if method == "" || path == "" || fn == nil {
		panic("xhttp: method, path, and handler are required")
	}
	spec.Method = method
	spec.Path = path
	key := method + " " + path

	reg.mu.Lock()
	if _, dup := reg.seen[key]; dup {
		reg.mu.Unlock()
		panic("xhttp: duplicate route " + key)
	}
	reg.seen[key] = struct{}{}
	reg.routes = append(reg.routes, routeEntry{
		spec:     spec,
		reqType:  reflect.TypeOf((*Req)(nil)).Elem(),
		respType: reflect.TypeOf((*Resp)(nil)).Elem(),
	})
	reg.mu.Unlock()

	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Req
		if err := decodeRequest(r, &req); err != nil {
			xresp.WriteError(w, r, xerr.InvalidArgument(err.Error()))
			return
		}
		if v, ok := any(&req).(Validator); ok {
			if err := v.Validate(); err != nil {
				xresp.WriteError(w, r, xerr.InvalidArgument(err.Error()))
				return
			}
		} else if v, ok := any(req).(Validator); ok {
			if err := v.Validate(); err != nil {
				xresp.WriteError(w, r, xerr.InvalidArgument(err.Error()))
				return
			}
		}
		resp, err := fn(r.Context(), req)
		if err != nil {
			xresp.WriteError(w, r, err)
			return
		}
		xresp.WriteJSON(w, r, resp)
	})

	for i := len(spec.Middlewares) - 1; i >= 0; i-- {
		if spec.Middlewares[i] != nil {
			h = spec.Middlewares[i](h)
		}
	}
	reg.mux.Handle(key, h)
}

func decodeRequest[Req any](r *http.Request, dst *Req) error {
	rv := reflect.ValueOf(dst).Elem()
	if rv.Kind() == reflect.Struct {
		if err := bindQueryParams(r, rv); err != nil {
			return err
		}
	}
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodDelete {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, dst); err != nil {
				return fmt.Errorf("invalid json body: %w", err)
			}
		}
	}
	return nil
}

func bindQueryParams(r *http.Request, rv reflect.Value) error {
	q := r.URL.Query()
	if len(q) == 0 {
		return nil
	}
	rt := rv.Type()
	for i := 0; i < rv.NumField(); i++ {
		f := rv.Field(i)
		sf := rt.Field(i)
		if !sf.IsExported() || !f.CanSet() {
			continue
		}
		if f.Kind() == reflect.Struct {
			if err := bindQueryParams(r, f); err != nil {
				return err
			}
			continue
		}
		name := sf.Tag.Get("query")
		if name == "" {
			if r.Method == http.MethodGet || r.Method == http.MethodDelete {
				name = strings.Split(sf.Tag.Get("json"), ",")[0]
			}
		}
		if name == "" || name == "-" {
			continue
		}
		raw := q.Get(name)
		if raw == "" {
			continue
		}
		if err := setScalar(f, raw); err != nil {
			return fmt.Errorf("invalid query param %q: %w", name, err)
		}
	}
	return nil
}

func setScalar(f reflect.Value, raw string) error {
	switch f.Kind() {
	case reflect.String:
		f.SetString(raw)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return err
		}
		f.SetBool(b)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, f.Type().Bits())
		if err != nil {
			return err
		}
		f.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(raw, 10, f.Type().Bits())
		if err != nil {
			return err
		}
		f.SetUint(n)
	case reflect.Float32, reflect.Float64:
		v, err := strconv.ParseFloat(raw, f.Type().Bits())
		if err != nil {
			return err
		}
		f.SetFloat(v)
	default:
		return errors.New("unsupported query parameter type")
	}
	return nil
}
