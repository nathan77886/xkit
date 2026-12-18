package xconfig

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Validator is optionally implemented by config structs to validate loaded settings.
type Validator interface {
	Validate() error
}

type loadOptions struct {
	envPrefix    string
	optionalFile bool
	lookupEnv    func(string) (string, bool)
}

// Option configures Load behavior.
type Option func(*loadOptions)

// WithEnvPrefix sets the environment variable prefix (e.g. "APP" -> APP_PORT).
func WithEnvPrefix(prefix string) Option {
	return func(o *loadOptions) {
		o.envPrefix = strings.TrimRight(strings.ToUpper(strings.TrimSpace(prefix)), "_")
	}
}

// WithOptionalFile allows loading to proceed when the YAML file does not exist.
func WithOptionalFile() Option {
	return func(o *loadOptions) {
		o.optionalFile = true
	}
}

// WithLookupEnv overrides os.LookupEnv (primarily for deterministic testing).
func WithLookupEnv(fn func(string) (string, bool)) Option {
	return func(o *loadOptions) {
		if fn != nil {
			o.lookupEnv = fn
		}
	}
}

// Load reads a YAML file (optional when path is empty or WithOptionalFile is set),
// applies environment overrides for flat and nested struct fields, and invokes
// Validate() if *T implements Validator.
func Load[T any](path string, opts ...Option) (*T, error) {
	cfg := new(T)
	lo := &loadOptions{
		lookupEnv: os.LookupEnv,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(lo)
		}
	}

	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			if !(lo.optionalFile && errors.Is(err, os.ErrNotExist)) {
				return nil, fmt.Errorf("xconfig: read %q: %w", path, err)
			}
		} else if len(raw) > 0 {
			if err := yaml.Unmarshal(raw, cfg); err != nil {
				return nil, fmt.Errorf("xconfig: parse yaml %q: %w", path, err)
			}
		}
	}

	val := reflect.ValueOf(cfg).Elem()
	if val.Kind() == reflect.Struct {
		if err := applyEnvStruct(val, lo.envPrefix, lo.lookupEnv); err != nil {
			return nil, err
		}
	}

	if v, ok := any(cfg).(Validator); ok {
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("xconfig: validate: %w", err)
		}
	}
	return cfg, nil
}

func applyEnvStruct(v reflect.Value, prefix string, lookup func(string) (string, bool)) error {
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		sf := t.Field(i)
		if !sf.IsExported() || !field.CanSet() {
			continue
		}

		name := fieldEnvSegment(sf)
		if name == "-" {
			continue
		}
		key := name
		if prefix != "" {
			key = prefix + "_" + name
		}

		if field.Kind() == reflect.Struct && field.Type() != reflect.TypeOf(time.Time{}) {
			nextPrefix := key
			if strings.Contains(sf.Tag.Get("yaml"), "inline") {
				nextPrefix = prefix
			}
			if err := applyEnvStruct(field, nextPrefix, lookup); err != nil {
				return err
			}
			continue
		}

		if field.Kind() == reflect.Pointer && field.Type().Elem().Kind() == reflect.Struct {
			if field.IsNil() {
				continue
			}
			if err := applyEnvStruct(field.Elem(), key, lookup); err != nil {
				return err
			}
			continue
		}

		raw, ok := lookup(key)
		if !ok {
			continue
		}
		if err := setFieldFromString(field, raw); err != nil {
			return fmt.Errorf("xconfig: env %s: %w", key, err)
		}
	}
	return nil
}

func fieldEnvSegment(sf reflect.StructField) string {
	if tag := sf.Tag.Get("env"); tag != "" {
		return strings.ToUpper(strings.TrimSpace(tag))
	}
	if tag := sf.Tag.Get("yaml"); tag != "" {
		part := strings.Split(tag, ",")[0]
		if part == "-" {
			return "-"
		}
		if part != "" {
			return strings.ToUpper(strings.ReplaceAll(part, "-", "_"))
		}
	}
	return strings.ToUpper(sf.Name)
}

func setFieldFromString(field reflect.Value, raw string) error {
	if field.Type() == reflect.TypeOf(time.Duration(0)) {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return err
		}
		field.SetInt(int64(d))
		return nil
	}

	switch field.Kind() {
	case reflect.String:
		field.SetString(raw)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return err
		}
		field.SetBool(b)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, field.Type().Bits())
		if err != nil {
			return err
		}
		field.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(raw, 10, field.Type().Bits())
		if err != nil {
			return err
		}
		field.SetUint(n)
	case reflect.Float32, reflect.Float64:
		f, err := strconv.ParseFloat(raw, field.Type().Bits())
		if err != nil {
			return err
		}
		field.SetFloat(f)
	case reflect.Slice:
		if field.Type().Elem().Kind() == reflect.String {
			if strings.TrimSpace(raw) == "" {
				field.Set(reflect.MakeSlice(field.Type(), 0, 0))
				return nil
			}
			parts := strings.Split(raw, ",")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				out = append(out, strings.TrimSpace(p))
			}
			field.Set(reflect.ValueOf(out))
			return nil
		}
		return fmt.Errorf("unsupported slice element kind %s", field.Type().Elem().Kind())
	default:
		return fmt.Errorf("unsupported kind %s", field.Kind())
	}
	return nil
}
