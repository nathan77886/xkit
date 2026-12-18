package xgorm_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
	"sync"
	"testing"

	"github.com/nathan77886/xkit/plugins/xgorm"
	"github.com/nathan77886/xkit/plugins/xgorm/xschema"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

type fakePool struct {
	name      string
	mu        sync.Mutex
	began     int
	committed int
	rolled    int
	execSQL   []string
	rowQuery  func(query string, args []any) *sql.Row
	rowsQuery func(query string, args []any) (*sql.Rows, error)
}

func (p *fakePool) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errors.New("not implemented")
}

func (p *fakePool) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	p.mu.Lock()
	p.execSQL = append(p.execSQL, query)
	p.mu.Unlock()
	return driver.RowsAffected(1), nil
}

func (p *fakePool) QueryContext(_ context.Context, query string, args ...any) (*sql.Rows, error) {
	if p.rowsQuery != nil {
		return p.rowsQuery(query, args)
	}
	return nil, errors.New("no rows query handler")
}

func (p *fakePool) QueryRowContext(_ context.Context, query string, args ...any) *sql.Row {
	if p.rowQuery != nil {
		return p.rowQuery(query, args)
	}
	return nil
}

func (p *fakePool) BeginTx(_ context.Context, _ *sql.TxOptions) (gorm.ConnPool, error) {
	p.mu.Lock()
	p.began++
	p.mu.Unlock()
	return &fakeTx{parent: p}, nil
}

type fakeTx struct {
	parent *fakePool
}

func (t *fakeTx) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return t.parent.PrepareContext(ctx, q)
}
func (t *fakeTx) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return t.parent.ExecContext(ctx, q, a...)
}
func (t *fakeTx) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	return t.parent.QueryContext(ctx, q, a...)
}
func (t *fakeTx) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	return t.parent.QueryRowContext(ctx, q, a...)
}
func (t *fakeTx) Commit() error {
	t.parent.mu.Lock()
	t.parent.committed++
	t.parent.mu.Unlock()
	return nil
}
func (t *fakeTx) Rollback() error {
	t.parent.mu.Lock()
	t.parent.rolled++
	t.parent.mu.Unlock()
	return nil
}

type mockDialector struct {
	pool gorm.ConnPool
}

func (d mockDialector) Name() string { return "mock" }
func (d mockDialector) Initialize(db *gorm.DB) error {
	db.Config.ConnPool = d.pool
	return nil
}
func (d mockDialector) Migrator(*gorm.DB) gorm.Migrator         { return nil }
func (d mockDialector) DataTypeOf(*schema.Field) string         { return "text" }
func (d mockDialector) DefaultValueOf(*schema.Field) clause.Expression {
	return clause.Expr{SQL: "DEFAULT"}
}
func (d mockDialector) BindVarTo(w clause.Writer, _ *gorm.Statement, _ any) {
	_ = w.WriteByte('?')
}
func (d mockDialector) QuoteTo(w clause.Writer, s string) {
	_, _ = w.WriteString(s)
}
func (d mockDialector) Explain(sql string, _ ...any) string { return sql }

func openMockDB(t *testing.T, name string) (*gorm.DB, *fakePool) {
	t.Helper()
	pool := &fakePool{name: name}
	db, err := gorm.Open(mockDialector{pool: pool}, &gorm.Config{
		SkipDefaultTransaction: true,
	})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	return db, pool
}

func TestTransactionPoolIsolationAndNesting(t *testing.T) {
	dbA, poolA := openMockDB(t, "A")
	dbB, _ := openMockDB(t, "B")

	err := xgorm.Transaction(context.Background(), dbA, func(ctx context.Context) error {
		if !xgorm.InTransaction(ctx, dbA) {
			t.Fatalf("expected dbA to be in transaction")
		}
		if xgorm.InTransaction(ctx, dbB) {
			t.Fatalf("dbB must NOT inherit dbA transaction")
		}

		// Nested tx with nil opts reuses outer tx.
		if err := xgorm.Transaction(ctx, dbA, func(innerCtx context.Context) error {
			conn := xgorm.DB(innerCtx, dbA)
			if conn == nil {
				t.Fatalf("expected non-nil conn")
			}
			return nil
		}); err != nil {
			return err
		}

		// Nested tx with explicit TxOptions must fail.
		errOpt := xgorm.Transaction(ctx, dbA, func(context.Context) error {
			return nil
		}, &sql.TxOptions{Isolation: sql.LevelSerializable})
		if !errors.Is(errOpt, xgorm.ErrNestedTxOptions) {
			t.Fatalf("expected ErrNestedTxOptions, got %v", errOpt)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Transaction failed: %v", err)
	}
	if poolA.began != 1 || poolA.committed != 1 || poolA.rolled != 0 {
		t.Fatalf("unexpected tx counts: began=%d committed=%d rolled=%d", poolA.began, poolA.committed, poolA.rolled)
	}
}

func TestExecCASAndInChunks(t *testing.T) {
	if err := xgorm.ExecCAS(&gorm.DB{RowsAffected: 1}); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
	if err := xgorm.ExecCAS(&gorm.DB{RowsAffected: 0}); !errors.Is(err, xgorm.ErrConcurrentModification) {
		t.Fatalf("expected ErrConcurrentModification, got %v", err)
	}

	var got [][]int
	err := xgorm.InChunks([]int{1, 2, 3, 4, 5}, 2, func(chunk []int) error {
		cp := append([]int(nil), chunk...)
		got = append(got, cp)
		return nil
	})
	if err != nil {
		t.Fatalf("InChunks: %v", err)
	}
	want := [][]int{{1, 2}, {3, 4}, {5}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

type sampleModelA struct {
	ID   int64  `gorm:"primaryKey"`
	Name string `gorm:"size:64;not null"`
}

type sampleModelB struct {
	ID    int64  `gorm:"primaryKey"`
	Code  string `gorm:"size:32;uniqueIndex"`
	State int    `gorm:"not null"`
}

func TestSchemaFingerprintDeterminism(t *testing.T) {
	spec1 := xschema.Spec{
		Scope:    "orders",
		Models:   []any{&sampleModelA{}, &sampleModelB{}},
		ExtraSQL: []string{"CREATE INDEX IF NOT EXISTS idx_a_name ON sample_model_a (name)"},
	}
	spec2 := xschema.Spec{
		Scope:    "orders",
		Models:   []any{sampleModelB{}, sampleModelA{}},
		ExtraSQL: []string{"CREATE   INDEX  IF NOT EXISTS idx_a_name ON sample_model_a (name)"},
	}
	fp1, err := spec1.Fingerprint()
	if err != nil {
		t.Fatalf("fp1: %v", err)
	}
	fp2, err := spec2.Fingerprint()
	if err != nil {
		t.Fatalf("fp2: %v", err)
	}
	if fp1 != fp2 || len(fp1) != 64 {
		t.Fatalf("expected identical 64-char sha256, got %q vs %q", fp1, fp2)
	}
	_ = io.EOF
}
