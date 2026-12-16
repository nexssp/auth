package auth

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestServiceStorePostgresConformance(t *testing.T) {
	if strings.TrimSpace(os.Getenv("AUTH_TEST_POSTGRES_DSN")) == "" {
		t.Skip("set AUTH_TEST_POSTGRES_DSN to run PostgreSQL conformance tests")
	}
	runServiceStoreConformanceSuite(t, serviceStoreConformanceBackend{
		openStore:                   newPostgresServiceStoreTest,
		installSessionDeleteFailure: installPostgresSessionDeleteFailure,
	})
}

func newPostgresServiceStoreTest(t *testing.T, config ServiceStoreConfig) (*gorm.DB, *ServiceStore) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("AUTH_TEST_POSTGRES_DSN"))
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Host == "" {
		t.Fatal("AUTH_TEST_POSTGRES_DSN must be a valid PostgreSQL URL")
	}

	adminDB, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open PostgreSQL test database: %v", err)
	}
	adminSQL, err := adminDB.DB()
	if err != nil {
		t.Fatalf("get PostgreSQL test database connection: %v", err)
	}
	adminSQL.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = adminSQL.Close() })
	if err := adminSQL.PingContext(context.Background()); err != nil {
		t.Fatalf("ping PostgreSQL test database: %v", err)
	}

	schema := "auth_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err := adminDB.Exec("CREATE SCHEMA " + schema).Error; err != nil {
		t.Fatalf("create isolated PostgreSQL test schema: %v", err)
	}
	t.Cleanup(func() {
		if err := adminDB.Exec("DROP SCHEMA " + schema + " CASCADE").Error; err != nil {
			t.Errorf("drop isolated PostgreSQL test schema: %v", err)
		}
	})

	isolatedURL := *parsed
	query := isolatedURL.Query()
	query.Set("search_path", schema)
	isolatedURL.RawQuery = query.Encode()
	db, err := gorm.Open(postgres.Open(isolatedURL.String()), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent), TranslateError: true,
	})
	if err != nil {
		t.Fatalf("open isolated PostgreSQL test schema: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get isolated PostgreSQL test connection: %v", err)
	}
	sqlDB.SetMaxOpenConns(16)
	sqlDB.SetMaxIdleConns(16)
	t.Cleanup(func() { _ = sqlDB.Close() })

	store, err := NewServiceStore(db, config)
	if err != nil {
		t.Fatalf("NewServiceStore(): %v", err)
	}
	return db, store
}

func installPostgresSessionDeleteFailure(t *testing.T, db *gorm.DB) func() {
	t.Helper()
	if err := db.Exec(`CREATE FUNCTION auth_test_fail_session_revocation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced session revocation failure'; END; $$`).Error; err != nil {
		t.Fatalf("create PostgreSQL failure function: %v", err)
	}
	if err := db.Exec(`CREATE TRIGGER fail_session_revocation BEFORE DELETE ON auth_service_sessions FOR EACH ROW EXECUTE FUNCTION auth_test_fail_session_revocation()`).Error; err != nil {
		t.Fatalf("create PostgreSQL failure trigger: %v", err)
	}
	return func() {
		if err := db.Exec("DROP TRIGGER fail_session_revocation ON auth_service_sessions").Error; err != nil {
			t.Errorf("drop PostgreSQL failure trigger: %v", err)
		}
		if err := db.Exec("DROP FUNCTION auth_test_fail_session_revocation()").Error; err != nil {
			t.Errorf("drop PostgreSQL failure function: %v", err)
		}
	}
}
