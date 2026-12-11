package nexssflow

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/nexssp/flow/compiler"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestHostRuntimeRunScopeClosesRuntime(t *testing.T) {
	ctx, flowScope := compiler.NewRunScope(context.Background())
	ctx, err := WithHostRuntimeScope(ctx)
	if err != nil {
		t.Fatalf("WithHostRuntimeScope(): %v", err)
	}
	hostScope, err := hostRuntimeScopeFromContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	runtime := newHostRuntimeTestValue(t)
	if err := installHostRuntime(ctx, hostScope, runtime); err != nil {
		t.Fatalf("installHostRuntime(): %v", err)
	}
	if hostScope.current() != runtime {
		t.Fatal("runtime was not attached to its invocation scope")
	}

	if err := flowScope.Close(ctx); err != nil {
		t.Fatalf("close Flow run scope: %v", err)
	}
	if !runtime.isClosed() {
		t.Fatal("Auth runtime remained open after the invocation ended")
	}
	if hostScope.current() != nil {
		t.Fatal("closed Auth runtime remained attached to its invocation scope")
	}
	if err := runtime.sqlDB.PingContext(context.Background()); err == nil {
		t.Fatal("database handle remained open after run-scope cleanup")
	}
}

func TestHostRuntimeCloseFlushesSQLiteWAL(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "auth.db")
	db, err := gorm.Open(sqlite.Open(databasePath+"?_journal_mode=WAL"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open WAL database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get WAL database handle: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	var journalMode string
	if err := db.Raw("PRAGMA journal_mode").Scan(&journalMode).Error; err != nil {
		t.Fatalf("read SQLite journal mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("SQLite journal mode = %q, want wal", journalMode)
	}
	if err := db.Exec("CREATE TABLE cleanup_probe (value TEXT NOT NULL)").Error; err != nil {
		t.Fatalf("create WAL probe table: %v", err)
	}
	if err := db.Exec("INSERT INTO cleanup_probe (value) VALUES (?)", "committed-before-close").Error; err != nil {
		t.Fatalf("write WAL probe row: %v", err)
	}
	runtime := &authHostRuntime{db: db, sqlDB: sqlDB}
	if err := runtime.close(); err != nil {
		t.Fatalf("close Auth runtime: %v", err)
	}
	if err := sqlDB.PingContext(context.Background()); err == nil {
		t.Fatal("database handle remained open after Auth runtime closure")
	}

	reopened, err := gorm.Open(sqlite.Open(databasePath+"?_journal_mode=WAL"), &gorm.Config{})
	if err != nil {
		t.Fatalf("reopen WAL database: %v", err)
	}
	reopenedSQLDB, err := reopened.DB()
	if err != nil {
		t.Fatalf("get reopened database handle: %v", err)
	}
	t.Cleanup(func() { _ = reopenedSQLDB.Close() })
	var value string
	if err := reopened.Raw("SELECT value FROM cleanup_probe").Scan(&value).Error; err != nil {
		t.Fatalf("read committed row after runtime closure: %v", err)
	}
	if value != "committed-before-close" {
		t.Fatalf("row after runtime closure = %q", value)
	}
}

func TestInstallHostRuntimeClosesResourcesOnStartupFailure(t *testing.T) {
	t.Run("missing Flow scope", func(t *testing.T) {
		ctx, err := WithHostRuntimeScope(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		hostScope, err := hostRuntimeScopeFromContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		runtime := newHostRuntimeTestValue(t)
		if err := installHostRuntime(ctx, hostScope, runtime); err == nil {
			t.Fatal("installHostRuntime() succeeded without a Flow cleanup scope")
		}
		assertHostRuntimeClosed(t, runtime)
		if hostScope.current() != nil {
			t.Fatal("failed runtime remained attached to its invocation scope")
		}
	})

	t.Run("cleanup registration failure", func(t *testing.T) {
		ctx, flowScope := compiler.NewRunScope(context.Background())
		ctx, err := WithHostRuntimeScope(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := flowScope.Close(ctx); err != nil {
			t.Fatal(err)
		}
		hostScope, err := hostRuntimeScopeFromContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		runtime := newHostRuntimeTestValue(t)
		if err := installHostRuntime(ctx, hostScope, runtime); err == nil {
			t.Fatal("installHostRuntime() succeeded after the Flow cleanup scope closed")
		}
		assertHostRuntimeClosed(t, runtime)
		if hostScope.current() != nil {
			t.Fatal("failed runtime remained attached to its invocation scope")
		}
	})
}

func newHostRuntimeTestValue(t *testing.T) *authHostRuntime {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:auth-runtime-scope-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open SQLite handle: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get SQLite handle: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	runtime := &authHostRuntime{db: db, sqlDB: sqlDB}
	t.Cleanup(func() { _ = runtime.close() })
	return runtime
}

func assertHostRuntimeClosed(t *testing.T, runtime *authHostRuntime) {
	t.Helper()
	if !runtime.isClosed() {
		t.Fatal("Auth runtime remained open after startup failure")
	}
	if err := runtime.sqlDB.PingContext(context.Background()); err == nil {
		t.Fatal("database handle remained open after startup failure")
	}
}
