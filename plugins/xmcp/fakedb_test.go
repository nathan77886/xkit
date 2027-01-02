package xmcp

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
)

type fakeDBState struct {
	mu                     sync.Mutex
	execLog                []string
	txReadOnly             bool
	forbidSetTxInsideTx    bool
	inTx                   bool
	readOnlyResp           string
	defaultReadOnlyResp    string
	mysqlSessionRO         string
	mysqlSuperRO           string
	probeErr               error
	queryDelay             time.Duration
	queryErr               error
	columns                []string
	rows                   [][]driver.Value
	tablesMeta             [][]driver.Value
	columnsMeta            [][]driver.Value
}

func newFakeSQLDB(st *fakeDBState) *sql.DB {
	return sql.OpenDB(&fakeConnector{state: st})
}

func (s *fakeDBState) recordExec(q string) {
	s.mu.Lock()
	s.execLog = append(s.execLog, q)
	s.mu.Unlock()
}

func (s *fakeDBState) snapshotExecLog() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.execLog))
	copy(out, s.execLog)
	return out
}

type fakeConnector struct {
	state *fakeDBState
}

func (c *fakeConnector) Connect(_ context.Context) (driver.Conn, error) {
	return &fakeConn{state: c.state}, nil
}

func (c *fakeConnector) Driver() driver.Driver { return fakeDriver{} }

type fakeDriver struct{}

func (fakeDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use sql.OpenDB")
}

type fakeConn struct {
	state *fakeDBState
}

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return &fakeTx{}, nil }

func (c *fakeConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.state.mu.Lock()
	c.state.txReadOnly = opts.ReadOnly
	c.state.inTx = true
	c.state.mu.Unlock()
	return &fakeTx{state: c.state}, nil
}

func (c *fakeConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.state.recordExec(query)
	c.state.mu.Lock()
	forbid := c.state.forbidSetTxInsideTx && c.state.inTx
	c.state.mu.Unlock()
	if forbid && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "SET TRANSACTION") {
		return nil, errors.New("Error 1568 (25001): Transaction characteristics can't be changed while a transaction is in progress")
	}
	return driver.RowsAffected(0), nil
}

func (c *fakeConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.state.recordExec(query)
	upper := strings.ToUpper(strings.TrimSpace(query))

	if upper == "SHOW DEFAULT_TRANSACTION_READ_ONLY" {
		if c.state.probeErr != nil {
			return nil, c.state.probeErr
		}
		resp := c.state.defaultReadOnlyResp
		if resp == "" {
			resp = "on"
		}
		return &fakeRows{
			cols: []string{"default_transaction_read_only"},
			data: [][]driver.Value{{resp}},
		}, nil
	}

	if upper == "SELECT @@SESSION.TRANSACTION_READ_ONLY, @@GLOBAL.SUPER_READ_ONLY" {
		if c.state.probeErr != nil {
			return nil, c.state.probeErr
		}
		sessRO := c.state.mysqlSessionRO
		if sessRO == "" {
			sessRO = "0"
		}
		superRO := c.state.mysqlSuperRO
		if superRO == "" {
			superRO = "0"
		}
		return &fakeRows{
			cols: []string{"session_ro", "super_ro"},
			data: [][]driver.Value{{sessRO, superRO}},
		}, nil
	}

	if upper == "SHOW TRANSACTION_READ_ONLY" || upper == "SELECT @@TRANSACTION_READ_ONLY" {
		resp := c.state.readOnlyResp
		if resp == "" {
			if strings.HasPrefix(upper, "SHOW") {
				resp = "on"
			} else {
				resp = "1"
			}
		}
		return &fakeRows{
			cols: []string{"transaction_read_only"},
			data: [][]driver.Value{{resp}},
		}, nil
	}

	if strings.Contains(strings.ToLower(query), "information_schema.tables") {
		return &fakeRows{
			cols: []string{"table_schema", "table_name", "table_type"},
			data: c.state.tablesMeta,
		}, nil
	}

	if strings.Contains(strings.ToLower(query), "information_schema.columns") {
		return &fakeRows{
			cols: []string{"table_schema", "column_name", "data_type", "is_nullable"},
			data: c.state.columnsMeta,
		}, nil
	}

	if c.state.queryDelay > 0 {
		select {
		case <-time.After(c.state.queryDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if c.state.queryErr != nil {
		return nil, c.state.queryErr
	}
	return &fakeRows{
		cols: c.state.columns,
		data: c.state.rows,
	}, nil
}

type fakeTx struct {
	state *fakeDBState
}

func (t *fakeTx) Commit() error {
	if t.state != nil {
		t.state.mu.Lock()
		t.state.inTx = false
		t.state.mu.Unlock()
	}
	return nil
}

func (t *fakeTx) Rollback() error {
	if t.state != nil {
		t.state.mu.Lock()
		t.state.inTx = false
		t.state.mu.Unlock()
	}
	return nil
}

type fakeRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}
