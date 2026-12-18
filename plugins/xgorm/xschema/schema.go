package xschema

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/nathan77886/xkit/plugins/xgorm"
	"gorm.io/gorm"
)

var (
	ErrInvalidSpec        = errors.New("xschema: invalid schema spec")
	ErrSchemaNotFound     = errors.New("xschema: schema_state record not found")
	ErrSchemaMismatch     = errors.New("xschema: schema fingerprint mismatch")
	ErrSchemaConflict     = errors.New("xschema: concurrent schema state update")
)

// SchemaState persists the active schema fingerprint in the database.
type SchemaState struct {
	Scope       string    `gorm:"primaryKey;size:128"`
	Fingerprint string    `gorm:"size:64;not null"`
	Version     int64     `gorm:"not null"`
	UpdatedAt   time.Time `gorm:"not null"`
}

// TableName sets the canonical table name.
func (SchemaState) TableName() string {
	return "schema_state"
}

// Spec declares the explicit model structs and extra DDL statements owned by a service.
type Spec struct {
	Scope    string
	Models   []any
	ExtraSQL []string
}

// Fingerprint computes a deterministic SHA-256 hex digest of the schema spec.
func (s Spec) Fingerprint() (string, error) {
	if strings.TrimSpace(s.Scope) == "" {
		return "", fmt.Errorf("%w: scope is required", ErrInvalidSpec)
	}
	var parts []string
	parts = append(parts, "scope:"+strings.TrimSpace(s.Scope))

	modelDescs := make([]string, 0, len(s.Models))
	for _, m := range s.Models {
		if m == nil {
			return "", fmt.Errorf("%w: nil model", ErrInvalidSpec)
		}
		desc, err := describeModel(m)
		if err != nil {
			return "", err
		}
		modelDescs = append(modelDescs, desc)
	}
	sort.Strings(modelDescs)
	parts = append(parts, modelDescs...)

	for i, sqlStmt := range s.ExtraSQL {
		norm := strings.Join(strings.Fields(strings.TrimSpace(sqlStmt)), " ")
		if norm != "" {
			parts = append(parts, fmt.Sprintf("sql[%d]:%s", i, norm))
		}
	}

	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:]), nil
}

func describeModel(model any) (string, error) {
	t := reflect.TypeOf(model)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return "", fmt.Errorf("%w: model %T is not a struct", ErrInvalidSpec, model)
	}
	var b strings.Builder
	b.WriteString("model:")
	b.WriteString(t.PkgPath())
	b.WriteString(".")
	b.WriteString(t.Name())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		b.WriteString("|")
		b.WriteString(f.Name)
		b.WriteString(":")
		b.WriteString(f.Type.String())
		if tag := f.Tag.Get("gorm"); tag != "" {
			b.WriteString("[")
			b.WriteString(tag)
			b.WriteString("]")
		}
	}
	return b.String(), nil
}

// Migrate applies explicit models and extra SQL statements, then updates schema_state
// using optimistic version CAS without database advisory locks.
func Migrate(ctx context.Context, db *gorm.DB, spec Spec) (string, error) {
	if db == nil {
		return "", xgorm.ErrNilDB
	}
	fp, err := spec.Fingerprint()
	if err != nil {
		return "", err
	}

	conn := db.WithContext(ctx)
	allModels := make([]any, 0, len(spec.Models)+1)
	allModels = append(allModels, &SchemaState{})
	allModels = append(allModels, spec.Models...)

	if err := conn.AutoMigrate(allModels...); err != nil {
		return "", fmt.Errorf("xschema: automigrate: %w", err)
	}

	for i, stmt := range spec.ExtraSQL {
		trimmed := strings.TrimSpace(stmt)
		if trimmed == "" {
			continue
		}
		if err := conn.Exec(trimmed).Error; err != nil {
			return "", fmt.Errorf("xschema: extra sql[%d]: %w", i, err)
		}
	}

	var cur SchemaState
	err = conn.Where("scope = ?", spec.Scope).First(&cur).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		rec := SchemaState{
			Scope:       spec.Scope,
			Fingerprint: fp,
			Version:     1,
			UpdatedAt:   time.Now().UTC(),
		}
		if createErr := conn.Create(&rec).Error; createErr != nil {
			return "", fmt.Errorf("xschema: insert state: %w", createErr)
		}
		return fp, nil
	}
	if err != nil {
		return "", fmt.Errorf("xschema: query state: %w", err)
	}

	if cur.Fingerprint == fp {
		return fp, nil
	}

	res := conn.Model(&SchemaState{}).
		Where("scope = ? AND version = ?", spec.Scope, cur.Version).
		Updates(map[string]any{
			"fingerprint": fp,
			"version":     cur.Version + 1,
			"updated_at":  time.Now().UTC(),
		})
	if err := xgorm.ExecCAS(res); err != nil {
		if errors.Is(err, xgorm.ErrConcurrentModification) {
			return "", ErrSchemaConflict
		}
		return "", fmt.Errorf("xschema: update state: %w", err)
	}
	return fp, nil
}

// Verify checks read-only at service startup that the database's recorded schema_state
// fingerprint matches spec.Fingerprint().
func Verify(ctx context.Context, db *gorm.DB, spec Spec) error {
	if db == nil {
		return xgorm.ErrNilDB
	}
	want, err := spec.Fingerprint()
	if err != nil {
		return err
	}
	var cur SchemaState
	err = db.WithContext(ctx).Where("scope = ?", spec.Scope).First(&cur).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("%w: scope %q", ErrSchemaNotFound, spec.Scope)
	}
	if err != nil {
		return fmt.Errorf("xschema: verify query: %w", err)
	}
	if cur.Fingerprint != want {
		return fmt.Errorf("%w: scope=%q db=%s expected=%s", ErrSchemaMismatch, spec.Scope, cur.Fingerprint, want)
	}
	return nil
}
