package xgorm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"gorm.io/gorm"
)

var (
	// ErrNilDB is returned when a nil *gorm.DB is passed.
	ErrNilDB = errors.New("xgorm: nil db")
	// ErrNestedTxOptions is returned when a nested Transaction call specifies non-nil *sql.TxOptions.
	ErrNestedTxOptions = errors.New("xgorm: nested transaction cannot override sql.TxOptions")
	// ErrConcurrentModification is returned by ExecCAS when zero rows were affected.
	ErrConcurrentModification = errors.New("xgorm: concurrent modification (0 rows affected)")
)

type txCtxKey struct {
	pool gorm.ConnPool
}

func poolIdentity(db *gorm.DB) gorm.ConnPool {
	if db == nil || db.Config == nil {
		return nil
	}
	pool := db.Config.ConnPool
	if ps, ok := pool.(*gorm.PreparedStmtDB); ok && ps != nil {
		return ps.ConnPool
	}
	return pool
}

// DB returns the active transaction bound to db's underlying ConnPool in ctx,
// or db.WithContext(ctx) if no transaction for that pool is active.
func DB(ctx context.Context, db *gorm.DB) *gorm.DB {
	if db == nil {
		return nil
	}
	if ctx == nil {
		return db
	}
	pool := poolIdentity(db)
	if pool != nil {
		if active, ok := ctx.Value(txCtxKey{pool: pool}).(*gorm.DB); ok && active != nil {
			return active.WithContext(ctx)
		}
	}
	return db.WithContext(ctx)
}

// InTransaction reports whether ctx already holds an active transaction for db's ConnPool.
func InTransaction(ctx context.Context, db *gorm.DB) bool {
	if ctx == nil || db == nil {
		return false
	}
	pool := poolIdentity(db)
	if pool == nil {
		return false
	}
	active, ok := ctx.Value(txCtxKey{pool: pool}).(*gorm.DB)
	return ok && active != nil
}

// Transaction runs fn inside a database transaction bound to db's ConnPool in ctx.
// Nested calls on the same ConnPool reuse the outer transaction; passing non-nil
// *sql.TxOptions in a nested call returns ErrNestedTxOptions.
func Transaction(ctx context.Context, db *gorm.DB, fn func(ctx context.Context) error, opts ...*sql.TxOptions) error {
	if db == nil {
		return ErrNilDB
	}
	if fn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	pool := poolIdentity(db)
	if pool != nil {
		if active, ok := ctx.Value(txCtxKey{pool: pool}).(*gorm.DB); ok && active != nil {
			for _, o := range opts {
				if o != nil {
					return ErrNestedTxOptions
				}
			}
			return fn(ctx)
		}
	}

	return db.WithContext(ctx).Transaction(func(started *gorm.DB) error {
		txCtx := context.WithValue(ctx, txCtxKey{pool: pool}, started)
		return fn(txCtx)
	}, opts...)
}

// ExecCAS verifies that a conditional atomic update succeeded and modified exactly 1 row.
func ExecCAS(res *gorm.DB) error {
	if res == nil {
		return ErrNilDB
	}
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrConcurrentModification
	}
	if res.RowsAffected != 1 {
		return fmt.Errorf("xgorm: expected 1 row affected, got %d", res.RowsAffected)
	}
	return nil
}

// InChunks splits items into slices of at most size elements and invokes fn for each chunk.
func InChunks[T any](items []T, size int, fn func(chunk []T) error) error {
	if len(items) == 0 || fn == nil {
		return nil
	}
	if size <= 0 {
		size = 100
	}
	for start := 0; start < len(items); start += size {
		end := start + size
		if end > len(items) {
			end = len(items)
		}
		if err := fn(items[start:end]); err != nil {
			return err
		}
	}
	return nil
}
