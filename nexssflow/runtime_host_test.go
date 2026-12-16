package nexssflow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/kernel/xerr"
	"github.com/redis/go-redis/v9"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/nexssp/auth"
	"github.com/nexssp/auth/security/ratelimit"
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

func TestHealthReadinessBypassesAuthSessionHandling(t *testing.T) {
	runtime := &authHostRuntime{config: hostRuntimeConfig{sessionCookieName: "nflow_session"}}
	called := false
	next := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		called = true
		writer.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://accounts.example.test/health/ready", http.NoBody)
	request.AddCookie(&http.Cookie{Name: "nflow_session", Value: "first", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	request.AddCookie(&http.Cookie{Name: "nflow_session", Value: "duplicate", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	response := httptest.NewRecorder()
	runtime.middleware(next).ServeHTTP(response, request)
	if !called || response.Code != http.StatusNoContent {
		t.Fatalf("readiness request reached next handler = %v, status = %d; want true and %d", called, response.Code, http.StatusNoContent)
	}
}

func TestHostRuntimeReadyRequiresPostgresAndRedis(t *testing.T) {
	runtime := newHostRuntimeReadinessTestValue(t)
	if !runtime.ready() {
		t.Fatal("fully configured test runtime was not ready")
	}
	database := runtime.sqlDB
	runtime.sqlDB = nil
	if runtime.ready() {
		t.Fatal("runtime was ready without PostgreSQL")
	}
	runtime.sqlDB = database

	redisClient := runtime.redisClient
	runtime.redisClient = nil
	if runtime.ready() {
		t.Fatal("runtime was ready without Redis")
	}
	runtime.redisClient = redisClient
}

func TestHostRuntimeReadinessActionRequiresReadyRuntime(t *testing.T) {
	t.Run("missing scope", func(t *testing.T) {
		if err := runHostRuntimeReadinessAction(context.Background(), t); xerr.KindFrom(err) != xerr.KindUnavailable {
			t.Fatalf("readiness error kind = %q, want %q (err=%v)", xerr.KindFrom(err), xerr.KindUnavailable, err)
		}
	})

	t.Run("uninitialized runtime", func(t *testing.T) {
		ctx, err := WithHostRuntimeScope(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := runHostRuntimeReadinessAction(ctx, t); xerr.KindFrom(err) != xerr.KindUnavailable {
			t.Fatalf("readiness error kind = %q, want %q (err=%v)", xerr.KindFrom(err), xerr.KindUnavailable, err)
		}
	})

	t.Run("closed runtime", func(t *testing.T) {
		ctx, err := WithHostRuntimeScope(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		scope, err := hostRuntimeScopeFromContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		runtime := &authHostRuntime{}
		if err := runtime.close(); err != nil {
			t.Fatal(err)
		}
		if !scope.install(runtime) {
			t.Fatal("could not install closed runtime fixture")
		}
		if err := runHostRuntimeReadinessAction(ctx, t); xerr.KindFrom(err) != xerr.KindUnavailable {
			t.Fatalf("readiness error kind = %q, want %q (err=%v)", xerr.KindFrom(err), xerr.KindUnavailable, err)
		}
	})
}

func TestHostRuntimeReadinessActionRequiresDatabaseAndRedis(t *testing.T) {
	for _, dependency := range []string{"PostgreSQL", "Redis"} {
		t.Run("missing "+dependency, func(t *testing.T) {
			ctx, err := WithHostRuntimeScope(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			scope, err := hostRuntimeScopeFromContext(ctx)
			if err != nil {
				t.Fatal(err)
			}
			runtime := newHostRuntimeReadinessTestValue(t)
			if dependency == "PostgreSQL" {
				database := runtime.sqlDB
				runtime.sqlDB = nil
				defer func() { runtime.sqlDB = database }()
			} else {
				redisClient := runtime.redisClient
				runtime.redisClient = nil
				defer func() { runtime.redisClient = redisClient }()
			}
			if !scope.install(runtime) {
				t.Fatal("could not install runtime fixture")
			}
			if err := runHostRuntimeReadinessAction(ctx, t); xerr.KindFrom(err) != xerr.KindUnavailable {
				t.Fatalf("readiness error kind = %q, want %q (err=%v)", xerr.KindFrom(err), xerr.KindUnavailable, err)
			}
		})
	}
}

func TestHostRuntimeReadinessActionMapsCanceledParentContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx, err := WithHostRuntimeScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := hostRuntimeScopeFromContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !scope.install(newHostRuntimeReadinessTestValue(t)) {
		t.Fatal("could not install ready runtime fixture")
	}
	cancel()
	err = runHostRuntimeReadinessAction(ctx, t)
	if xerr.KindFrom(err) != xerr.KindCanceled || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled readiness error = (%q, %v), want Canceled wrapping context.Canceled", xerr.KindFrom(err), err)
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

func newHostRuntimeReadinessTestValue(t *testing.T) *authHostRuntime {
	t.Helper()
	runtime := newHostRuntimeTestValue(t)
	runtime.service = &auth.Service{}
	runtime.baseBoundary = &hostRequestBoundary{}
	runtime.requestBoundary = &auth.RateLimitedRequestBoundary{}
	runtime.actionBoundary = &runtimeActionBoundary{}
	runtime.targetLimiter = ratelimit.NewMemoryLimiter(1, 1)
	runtime.redisClient = redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
	runtime.config.publicOrigin = "https://accounts.example.test"
	runtime.config.sessionCookieName = "nflow_session"
	runtime.config.csrfCookieName = "nflow_csrf"
	return runtime
}

func runHostRuntimeReadinessAction(ctx context.Context, t *testing.T) error {
	t.Helper()
	for _, candidate := range hostRuntimeActions() {
		if candidate.Describe().Name == "auth.runtime.readiness" {
			_, err := candidate.DoAny(ctx, nil)
			return err
		}
	}
	t.Fatal("auth.runtime.readiness action is not registered")
	return nil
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
