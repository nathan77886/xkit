package xconfig

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type sampleDB struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

type sampleConfig struct {
	AppName string        `yaml:"app_name"`
	Debug   bool          `yaml:"debug"`
	Timeout time.Duration `yaml:"timeout"`
	Tags    []string      `yaml:"tags"`
	DB      sampleDB      `yaml:"db"`
}

func (c *sampleConfig) Validate() error {
	if c.AppName == "" {
		return errors.New("app_name required")
	}
	if c.DB.Port <= 0 {
		return errors.New("db.port must be positive")
	}
	return nil
}

func TestLoadYAMLAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
app_name: demo
debug: false
timeout: 5s
db:
  host: localhost
  port: 5432
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	env := map[string]string{
		"SVC_DEBUG":   "true",
		"SVC_TIMEOUT": "12s",
		"SVC_TAGS":    "alpha, beta",
		"SVC_DB_HOST": "10.0.0.2",
		"SVC_DB_PORT": "5433",
	}

	cfg, err := Load[sampleConfig](path,
		WithEnvPrefix("SVC"),
		WithLookupEnv(func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		}),
	)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.AppName != "demo" || !cfg.Debug || cfg.Timeout != 12*time.Second {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if cfg.DB.Host != "10.0.0.2" || cfg.DB.Port != 5433 {
		t.Fatalf("unexpected db cfg: %+v", cfg.DB)
	}
	if len(cfg.Tags) != 2 || cfg.Tags[0] != "alpha" || cfg.Tags[1] != "beta" {
		t.Fatalf("unexpected tags: %v", cfg.Tags)
	}
}

func TestLoadOptionalFileAndValidationFailure(t *testing.T) {
	_, err := Load[sampleConfig]("/nonexistent/file.yaml",
		WithOptionalFile(),
		WithEnvPrefix("SVC"),
		WithLookupEnv(func(string) (string, bool) { return "", false }),
	)
	if err == nil {
		t.Fatalf("expected validation error")
	}
}
