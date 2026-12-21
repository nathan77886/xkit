package archtest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveReceiverTypes(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
		want int
	}{
		{"fluent parameter", `import "gorm.io/gorm"
func run(conn *gorm.DB) { conn.WithContext(ctx).Where("id = ?", id).Save(&m) }`, 1},
		{"renamed import and field", `import orm "gorm.io/gorm"
type Store struct { writer *orm.DB }
func (s *Store) run() { (s.writer).Debug().Save(&m) }`, 1},
		{"two fields named DB", `import "gorm.io/gorm"
type Settings struct{}
type A struct { DB *Settings }
type B struct { DB *gorm.DB }
func run(a A, b B) { a.DB.Save(); b.DB.Save(&m) }`, 1},
		{"unrelated field with arguments", `type Config struct{}
type Store struct{ DB Config }
func (s Store) run() { s.DB.WithContext(ctx).Save(&m) }`, 0},
		{"other package also named gorm", `import gorm "example.org/gorm"
func run(db *gorm.DB) { db.Save(&m) }`, 0},
		{"unrelated helper returns settings", `type Config struct{}
type Store struct{}
func (Store) DB() *Config { return &Config{} }
func run(s Store) { s.DB().Save() }`, 0},
		{"shadowed local", `import dbpkg "gorm.io/gorm"
type Settings struct{}
func run() {
	var conn *dbpkg.DB
	{ var conn Settings; conn.Save() }
	conn.Save(&m)
}`, 1},
		{"function literal", `import "gorm.io/gorm"
var callback = func(writer *gorm.DB) { writer.Session(opts).Save(&m) }`, 1},
		{"typed helper", `import "gorm.io/gorm"
type Store struct{}
func (s *Store) DB() *gorm.DB { return nil }
func run(s *Store) { s.DB().WithContext(ctx).Save(&m) }`, 1},
		{"aliased helper", `import x "github.com/nathan77886/xkit/plugins/xgorm"
func run() { x.DB(ctx, pool).Where("id = ?", id).Save(&m) }`, 1},
		{"local settings", `type Settings struct{}
func run() { db := Settings{}; db.Save() }`, 0},
		{"imported settings", `import "example.org/settings"
type Store struct { DB *settings.Store }
func run(s *Store) { s.DB.Save() }`, 0},
		{"cyclic alias", `type A = B
type B = A
func run(a A) { a.Save() }`, 0},
		{"type alias", `import orm "gorm.io/gorm"
type Handle = *orm.DB
func run(h Handle) { h.Save(&m) }`, 1},
		{"pointer through alias", `import "gorm.io/gorm"
type Handle = gorm.DB
func run(ptr *Handle) { (*ptr).Save(&m) }`, 1},
		{"multiple parameters", `import "gorm.io/gorm"
func run(read, write *gorm.DB) { read.Save(&m); write.Where(cond).Save(&m) }`, 2},
		{"unrelated qualified field", `import "database/sql"
type Store struct{ DB *sql.DB }
func run(s *Store) { s.DB.Save(&m) }`, 0},
		{"unresolved name fallback", `func run() { db.Save(&m); cfg.WithContext(ctx).Save() }`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runArchOnFile(t, "store/write.go", "package store\n"+tc.src, nil)
			if countRule(got, "NoDBLocksOrSave") != tc.want {
				t.Fatalf("want %d Save violations, got %v", tc.want, got)
			}
		})
	}
}

func TestSaveReceiverAcrossFiles(t *testing.T) {
	root := t.TempDir()
	for name, src := range map[string]string{
		"types.go": `package store
import orm "gorm.io/gorm"
type Config struct{}
type Store struct { DB Config; writer *orm.DB }`,
		"write.go": `package store
func (s *Store) run() {
	s.DB.Save()
	s.writer.WithContext(ctx).Save(&m)
}`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Run(DefaultConfig(root))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].File != "write.go" || got[0].Line != 4 || got[0].Rule != "NoDBLocksOrSave" {
		t.Fatalf("expected only write.go:4, got %v", got)
	}
}

func TestSaveReceiverAllowlist(t *testing.T) {
	got := runArchOnFile(t, "store/write.go", `package store
import "gorm.io/gorm"
func run(conn *gorm.DB) { conn.Save(&m) }`, func(cfg *Config) {
		cfg.AllowDBLocksOrSave = []string{"store"}
	})
	if len(got) != 0 {
		t.Fatalf("allowlisted file produced %v", got)
	}
}
