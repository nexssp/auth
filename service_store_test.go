package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newServiceStoreTest(t *testing.T, config ServiceStoreConfig) (*gorm.DB, *ServiceStore) {
	t.Helper()
	dsn := "file:" + uuid.NewString() + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), TranslateError: true})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get underlying database: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	store, err := NewServiceStore(db, config)
	if err != nil {
		t.Fatalf("NewServiceStore(): %v", err)
	}
	return db, store
}

func defaultServiceStoreTestConfig() ServiceStoreConfig {
	return ServiceStoreConfig{
		EmailVerificationMode: VerificationOptional,
		RegistrationEnabled:   true,
		SessionAbsoluteLife:   24 * time.Hour,
		SessionIdleLife:       time.Hour,
	}
}

func migrateServiceStoreTest(t *testing.T, store *ServiceStore) {
	t.Helper()
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate(): %v", err)
	}
}

func createServiceStoreTestAccount(t *testing.T, store *ServiceStore, email, username string, termsAccepted bool) Account {
	t.Helper()
	account, err := store.CreatePasswordAccount(context.Background(), RegistrationAttempt{
		Email: email, Username: username, TermsAccepted: termsAccepted,
	}, NewPasswordAccount{
		Email: email, Username: username, PasswordHash: "test-password-hash",
	})
	if err != nil {
		t.Fatalf("CreatePasswordAccount(): %v", err)
	}
	return account
}

func TestServiceStoreMigrationCreateAndFind(t *testing.T) {
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	if _, err := store.FindByEmail(context.Background(), "user@example.test"); err == nil {
		t.Fatal("FindByEmail succeeded before explicit migration")
	}
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, " User@Example.Test ", "Nexss.User", false)
	if account.Email != "user@example.test" || account.Username != "nexss.user" || account.ID == "" {
		t.Fatalf("created account was not normalized: %#v", account)
	}
	byEmail, err := store.FindByEmail(context.Background(), "USER@example.test")
	if err != nil || byEmail.ID != account.ID {
		t.Fatalf("FindByEmail() = (%#v, %v), want account %q", byEmail, err, account.ID)
	}
	byUsername, err := store.FindByIdentifier(context.Background(), "NEXSS.USER")
	if err != nil || byUsername.ID != account.ID {
		t.Fatalf("FindByIdentifier(username) = (%#v, %v), want account %q", byUsername, err, account.ID)
	}
	byID, err := store.FindByID(context.Background(), account.ID)
	if err != nil || byID.ID != account.ID {
		t.Fatalf("FindByID() = (%#v, %v), want account %q", byID, err, account.ID)
	}
}

func TestServiceStoreSchemaReadinessRequiresExplicitMigration(t *testing.T) {
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	if err := store.CheckSchema(context.Background()); err == nil {
		t.Fatal("CheckSchema() succeeded before migration")
	}
	migrateServiceStoreTest(t, store)
	if err := store.CheckSchema(context.Background()); err != nil {
		t.Fatalf("CheckSchema() after migration: %v", err)
	}
}

func TestServiceStoreListAccountsAfterUsesAccountTableAndBinaryOrder(t *testing.T) {
	db, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	for _, id := range []string{"acct_1", "acct-1", "acct.1", "acct1"} {
		row := serviceStoreAccount{
			ID: id, Email: id + "@example.test", Username: id, PasswordHash: "test-password-hash",
		}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("insert account %q: %v", id, err)
		}
	}
	service := &Service{config: ServiceConfig{Accounts: store}}
	firstPage, cursor, err := service.ListAccountsPage(context.Background(), "", 2)
	if err != nil {
		t.Fatalf("ListAccountsPage(first): %v", err)
	}
	if len(firstPage) != 2 || firstPage[0].ID != "acct-1" || firstPage[1].ID != "acct.1" || cursor == "" {
		t.Fatalf("first page = %#v, cursor=%q; want acct-1, acct.1 and a next cursor", firstPage, cursor)
	}
	secondPage, nextCursor, err := service.ListAccountsPage(context.Background(), cursor, 2)
	if err != nil {
		t.Fatalf("ListAccountsPage(second): %v", err)
	}
	if len(secondPage) != 2 || secondPage[0].ID != "acct1" || secondPage[1].ID != "acct_1" || nextCursor != "" {
		t.Fatalf("second page = %#v, cursor=%q; want acct1, acct_1 and no next cursor", secondPage, nextCursor)
	}
}

func TestServiceStoreListAccountsAfterRejectsInvalidID(t *testing.T) {
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	if _, _, err := store.ListAccountsAfter(context.Background(), "account\x00id", 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ListAccountsAfter() error = %v, want ErrInvalidInput", err)
	}
}

func TestServiceStoreRejectsInviteCodesWithoutInvitePolicy(t *testing.T) {
	config := defaultServiceStoreTestConfig()
	config.RejectUnconfiguredInviteCodes = true
	_, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	_, err := store.CreatePasswordAccount(context.Background(), RegistrationAttempt{
		Email: "user@example.test", Username: "user", InviteCode: "ignored-code",
	}, NewPasswordAccount{Email: "user@example.test", Username: "user", PasswordHash: "test-password-hash"})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreatePasswordAccount() with unsupported invite code error = %v, want ErrInvalidInput", err)
	}
}

func TestServiceStoreDuplicateEmailAndUsernameAreTyped(t *testing.T) {
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	createServiceStoreTestAccount(t, store, "existing@example.test", "first.user", false)

	for _, test := range []struct {
		name     string
		email    string
		username string
	}{
		{name: "email", email: "EXISTING@example.test", username: "second.user"},
		{name: "username", email: "another@example.test", username: "FIRST.USER"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := store.CreatePasswordAccount(context.Background(), RegistrationAttempt{}, NewPasswordAccount{
				Email: test.email, Username: test.username, PasswordHash: "hash",
			})
			var duplicate *AccountAlreadyExistsError
			if !errors.Is(err, ErrAccountAlreadyExists) || !errors.As(err, &duplicate) {
				t.Fatalf("CreatePasswordAccount() error = %v, want typed duplicate wrapping ErrAccountAlreadyExists", err)
			}
		})
	}
}

func TestServiceStoreUniqueViolationRequiresTranslatedGORMError(t *testing.T) {
	if !isServiceStoreUniqueViolation(gorm.ErrDuplicatedKey) {
		t.Fatal("GORM ErrDuplicatedKey was not recognized")
	}
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get underlying database: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	sqlDB.SetMaxOpenConns(1)
	if err := db.Exec("CREATE TABLE unique_values (value TEXT UNIQUE)").Error; err != nil {
		t.Fatalf("create unique table: %v", err)
	}
	if err := db.Exec("INSERT INTO unique_values (value) VALUES ('duplicate')").Error; err != nil {
		t.Fatalf("insert first value: %v", err)
	}
	duplicateErr := db.Exec("INSERT INTO unique_values (value) VALUES ('duplicate')").Error
	if duplicateErr == nil {
		t.Fatal("second insert unexpectedly succeeded")
	}
	if isServiceStoreUniqueViolation(duplicateErr) {
		t.Fatalf("raw SQLite uniqueness error %T was classified as a translated GORM duplicate", duplicateErr)
	}
}

func TestServiceStoreConcurrentRegistrationEnforcesUniqueIdentity(t *testing.T) {
	const attempts = 8
	for _, test := range []struct {
		name     string
		email    func(int) string
		username func(int) string
	}{
		{
			name:  "email",
			email: func(int) string { return "shared@example.test" },
			username: func(i int) string {
				return fmt.Sprintf("email-race-%d", i)
			},
		},
		{
			name: "username",
			email: func(i int) string {
				return fmt.Sprintf("username-race-%d@example.test", i)
			},
			username: func(int) string { return "shared.username" },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			db, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
			migrateServiceStoreTest(t, store)

			start := make(chan struct{})
			results := make(chan error, attempts)
			var ready, finished sync.WaitGroup
			for i := range attempts {
				ready.Add(1)
				finished.Go(func() {
					ready.Done()
					<-start
					_, err := store.CreatePasswordAccount(context.Background(), RegistrationAttempt{}, NewPasswordAccount{
						Email: test.email(i), Username: test.username(i), PasswordHash: "test-password-hash",
					})
					results <- err
				})
			}
			ready.Wait()
			close(start)
			finished.Wait()
			close(results)

			successes := 0
			for err := range results {
				if err == nil {
					successes++
					continue
				}
				var duplicate *AccountAlreadyExistsError
				if !errors.Is(err, ErrAccountAlreadyExists) || !errors.As(err, &duplicate) {
					t.Errorf("concurrent CreatePasswordAccount() error = %v, want typed duplicate error", err)
				}
			}
			if successes != 1 {
				t.Errorf("successful registrations = %d, want exactly one", successes)
			}
			var accountCount int64
			if err := db.Model(&serviceStoreAccount{}).Count(&accountCount).Error; err != nil {
				t.Fatalf("count persisted accounts: %v", err)
			}
			if accountCount != 1 {
				t.Errorf("persisted accounts = %d, want exactly one", accountCount)
			}
		})
	}
}

func TestServiceStoreRegistrationAndTermsPolicy(t *testing.T) {
	config := defaultServiceStoreTestConfig()
	config.TermsRequired = true
	_, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	if _, err := store.CreatePasswordAccount(context.Background(), RegistrationAttempt{}, NewPasswordAccount{
		Email: "no-terms@example.test", Username: "no.terms", PasswordHash: "hash",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing required terms error = %v, want ErrInvalidInput", err)
	}
	createServiceStoreTestAccount(t, store, "terms@example.test", "terms.user", true)

	config.RegistrationEnabled = false
	_, disabled := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, disabled)
	if _, err := disabled.CreatePasswordAccount(context.Background(), RegistrationAttempt{TermsAccepted: true}, NewPasswordAccount{
		Email: "disabled@example.test", Username: "disabled", PasswordHash: "hash",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("disabled registration error = %v, want ErrInvalidInput", err)
	}
}

func TestNewServiceStoreRejectsUnsafeConfiguration(t *testing.T) {
	db, _ := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	for _, config := range []ServiceStoreConfig{
		{},
		{EmailVerificationMode: VerificationRequired, SessionAbsoluteLife: time.Hour},
		{EmailVerificationMode: VerificationRequired, SessionAbsoluteLife: time.Hour, SessionIdleLife: 2 * time.Hour},
		{EmailVerificationMode: VerificationRequired, SessionCookieName: "bad;name", SessionAbsoluteLife: time.Hour, SessionIdleLife: time.Minute},
		{EmailVerificationMode: VerificationRequired, SessionCookieName: "__Host-insecure", AllowInsecureCookies: true, SessionAbsoluteLife: time.Hour, SessionIdleLife: time.Minute},
		{EmailVerificationMode: VerificationRequired, SessionCookieName: "__Secure-insecure", AllowInsecureCookies: true, SessionAbsoluteLife: time.Hour, SessionIdleLife: time.Minute},
	} {
		if _, err := NewServiceStore(db, config); err == nil {
			t.Fatalf("NewServiceStore(%+v) unexpectedly succeeded", config)
		}
	}
	store, err := NewServiceStore(db, defaultServiceStoreTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	if store.config.SessionCookieName != "__Host-nexss_session" || !store.config.SessionCookieSecure {
		t.Fatalf("default cookie policy = (%q, secure=%t)", store.config.SessionCookieName, store.config.SessionCookieSecure)
	}
	insecure := defaultServiceStoreTestConfig()
	insecure.SessionCookieName = "nexss_session"
	insecure.AllowInsecureCookies = true
	store, err = NewServiceStore(db, insecure)
	if err != nil || store.config.SessionCookieSecure {
		t.Fatalf("explicit insecure test configuration = (store=%v, err=%v)", store, err)
	}
}

func TestNewServiceStoreRequiresTranslateError(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get underlying database: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	config := defaultServiceStoreTestConfig()
	if _, err := NewServiceStore(db, config); err == nil || !strings.Contains(err.Error(), "TranslateError: true") {
		t.Fatalf("NewServiceStore() with TranslateError disabled returned %v, want a TranslateError configuration error", err)
	}
	db.TranslateError = true
	if _, err := NewServiceStore(db, config); err != nil {
		t.Fatalf("NewServiceStore() with TranslateError enabled: %v", err)
	}
}

func TestServiceStoreOneTimeTokenSingleUseAndRollback(t *testing.T) {
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "verify@example.test", "verify.user", false)
	tokens := store.EmailVerificationTokens()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	value, err := tokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Issue(): %v", err)
	}
	var persisted serviceStoreOneTimeToken
	if err := store.query(context.Background()).Where("purpose = ?", emailVerificationPurpose).Take(&persisted).Error; err != nil {
		t.Fatalf("load persisted verification token: %v", err)
	}
	if persisted.Digest != TokenDigest(value) || persisted.Digest == value {
		t.Fatalf("persisted token digest = %q, want digest of issued value only", persisted.Digest)
	}

	rollbackErr := errors.New("callback rejected")
	err = tokens.Consume(context.Background(), value, now, func(ctx context.Context, subject string) error {
		if subject != account.ID {
			t.Fatalf("consume subject = %q, want %q", subject, account.ID)
		}
		if err := store.MarkEmailVerified(ctx, subject); err != nil {
			t.Fatalf("MarkEmailVerified() in token transaction: %v", err)
		}
		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("Consume() error = %v, want callback error", err)
	}
	unchanged, err := store.FindByID(context.Background(), account.ID)
	if err != nil || unchanged.EmailVerified {
		t.Fatalf("callback state did not roll back: account=%#v err=%v", unchanged, err)
	}
	if err := tokens.Consume(context.Background(), value, now, func(ctx context.Context, subject string) error {
		return store.MarkEmailVerified(ctx, subject)
	}); err != nil {
		t.Fatalf("Consume() after callback rollback: %v", err)
	}
	verified, err := store.FindByID(context.Background(), account.ID)
	if err != nil || !verified.EmailVerified {
		t.Fatalf("successful callback was not committed: account=%#v err=%v", verified, err)
	}
	if err := tokens.Consume(context.Background(), value, now, func(context.Context, string) error { return nil }); !errors.Is(err, ErrInvalidOneTimeToken) {
		t.Fatalf("second Consume() error = %v, want ErrInvalidOneTimeToken", err)
	}
}

func TestServiceStoreOneTimeTokenIsSingleUseUnderConcurrency(t *testing.T) {
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "concurrent-token@example.test", "concurrent.token", false)
	tokens := store.EmailVerificationTokens()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	value, err := tokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Issue(): %v", err)
	}

	const attempts = 12
	start := make(chan struct{})
	results := make(chan error, attempts)
	var ready, finished sync.WaitGroup
	var callbackCalls atomic.Int32
	for range attempts {
		ready.Add(1)
		finished.Go(func() {
			ready.Done()
			<-start
			results <- tokens.Consume(context.Background(), value, now, func(context.Context, string) error {
				callbackCalls.Add(1)
				return nil
			})
		})
	}
	ready.Wait()
	close(start)
	finished.Wait()
	close(results)

	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrInvalidOneTimeToken) {
			t.Errorf("concurrent Consume() error = %v, want ErrInvalidOneTimeToken", err)
		}
	}
	if successes != 1 || callbackCalls.Load() != 1 {
		t.Fatalf("successful consumes = %d, callback calls = %d; want exactly one each", successes, callbackCalls.Load())
	}
}

func TestServiceStoreOneTimeTokenReplacementAndExpiry(t *testing.T) {
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "replace@example.test", "replace.user", false)
	tokens := store.PasswordResetTokens()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	oldValue, err := tokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	newValue, err := tokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := tokens.Consume(context.Background(), oldValue, now, func(context.Context, string) error { return nil }); !errors.Is(err, ErrInvalidOneTimeToken) {
		t.Fatalf("replaced token error = %v, want ErrInvalidOneTimeToken", err)
	}
	if err := tokens.Consume(context.Background(), newValue, now.Add(time.Hour), func(context.Context, string) error { return nil }); !errors.Is(err, ErrInvalidOneTimeToken) {
		t.Fatalf("expired token error = %v, want ErrInvalidOneTimeToken", err)
	}
}

func TestServiceStoreBrowserSessionCookieRotationRevocationAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	config := defaultServiceStoreTestConfig()
	config.Now = func() time.Time { return now }
	_, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "session@example.test", "session.user", false)

	request := httptest.NewRequestWithContext(context.Background(), "GET", "https://auth.example.test/", http.NoBody)
	response := httptest.NewRecorder()
	ctx := WithHTTPExchange(request.Context(), request, response)
	if err := store.EstablishBrowserSession(ctx, BrowserSession{Subject: account.ID, AuthVersion: account.AuthVersion, StartedAt: now, ExpiresAt: now.Add(12 * time.Hour)}); err != nil {
		t.Fatalf("EstablishBrowserSession(): %v", err)
	}
	first := response.Result().Cookies()
	if len(first) != 1 {
		t.Fatalf("initial cookie count = %d, want 1", len(first))
	}
	firstCookie := first[0]
	if firstCookie.Name != "__Host-nexss_session" || !firstCookie.Secure || !firstCookie.HttpOnly || firstCookie.SameSite != http.SameSiteLaxMode || firstCookie.Path != "/" || firstCookie.Domain != "" {
		t.Fatalf("unsafe session cookie flags: %#v", firstCookie)
	}

	rotatedRequest := httptest.NewRequestWithContext(context.Background(), "GET", "https://auth.example.test/", http.NoBody)
	rotatedRequest.AddCookie(firstCookie)
	rotatedResponse := httptest.NewRecorder()
	rotatedCtx := WithHTTPExchange(rotatedRequest.Context(), rotatedRequest, rotatedResponse)
	if err := store.EstablishBrowserSession(rotatedCtx, BrowserSession{Subject: account.ID, AuthVersion: account.AuthVersion, StartedAt: now, ExpiresAt: now.Add(12 * time.Hour)}); err != nil {
		t.Fatalf("rotating EstablishBrowserSession(): %v", err)
	}
	rotatedCookies := rotatedResponse.Result().Cookies()
	if len(rotatedCookies) != 1 || rotatedCookies[0].Value == firstCookie.Value {
		t.Fatalf("session was not rotated: %#v", rotatedCookies)
	}
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(rotatedRequest.Context(), requestWithCookie(rotatedCookies[0]), httptest.NewRecorder())); err != nil || !active {
		t.Fatalf("CurrentBrowserSession() after rotation = (active=%t, err=%v)", active, err)
	}
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(requestWithCookie(firstCookie).Context(), requestWithCookie(firstCookie), httptest.NewRecorder())); err != nil || active {
		t.Fatalf("rotated-out cookie remained active: (active=%t, err=%v)", active, err)
	}

	if err := store.UpdatePasswordAndRevokeAuth(context.Background(), account.ID, "replacement-hash"); err != nil {
		t.Fatalf("UpdatePasswordAndRevokeAuth(): %v", err)
	}
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(requestWithCookie(rotatedCookies[0]).Context(), requestWithCookie(rotatedCookies[0]), httptest.NewRecorder())); err != nil || active {
		t.Fatalf("revoked session remained active: (active=%t, err=%v)", active, err)
	}

	freshRequest := httptest.NewRequestWithContext(context.Background(), "GET", "https://auth.example.test/", http.NoBody)
	freshResponse := httptest.NewRecorder()
	freshCtx := WithHTTPExchange(freshRequest.Context(), freshRequest, freshResponse)
	updatedAccount, err := store.FindByID(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EstablishBrowserSession(freshCtx, BrowserSession{Subject: updatedAccount.ID, AuthVersion: updatedAccount.AuthVersion, StartedAt: now, ExpiresAt: now.Add(12 * time.Hour)}); err != nil {
		t.Fatalf("EstablishBrowserSession() for expiry test: %v", err)
	}
	freshCookie := freshResponse.Result().Cookies()[0]
	now = now.Add(time.Hour)
	expiredRequest := requestWithCookie(freshCookie)
	expiredResponse := httptest.NewRecorder()
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(expiredRequest.Context(), expiredRequest, expiredResponse)); err != nil || active {
		t.Fatalf("idle-expired session = (active=%t, err=%v), want inactive", active, err)
	}
	clearedCookies := expiredResponse.Result().Cookies()
	if len(clearedCookies) == 0 || clearedCookies[0].MaxAge >= 0 {
		t.Fatal("idle-expired session cookie was not cleared")
	}
	clearedCookie := clearedCookies[0]
	if clearedCookie.Name != firstCookie.Name || clearedCookie.Value != "" || clearedCookie.Path != "/" || clearedCookie.Domain != "" || !clearedCookie.Secure || !clearedCookie.HttpOnly || clearedCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unsafe expired session cookie flags: %#v", clearedCookie)
	}
	if err := store.EndBrowserSession(context.Background()); err == nil {
		t.Fatal("EndBrowserSession succeeded without an HTTP exchange")
	}
}

func TestServiceStoreAbsoluteSessionExpiryAndMissingExchange(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	config := defaultServiceStoreTestConfig()
	config.SessionAbsoluteLife = 2 * time.Hour
	config.SessionIdleLife = time.Hour
	config.Now = func() time.Time { return now }
	_, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "absolute@example.test", "absolute.user", false)
	if err := store.EstablishBrowserSession(context.Background(), BrowserSession{Subject: account.ID, AuthVersion: account.AuthVersion, ExpiresAt: now.Add(time.Hour)}); err == nil {
		t.Fatal("EstablishBrowserSession succeeded without HTTP exchange")
	}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "https://auth.example.test/", http.NoBody)
	response := httptest.NewRecorder()
	if err := store.EstablishBrowserSession(WithHTTPExchange(request.Context(), request, response), BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion, StartedAt: now, ExpiresAt: now.Add(6 * time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession(): %v", err)
	}
	cookie := response.Result().Cookies()[0]
	if !cookie.Expires.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("absolute cookie expiry = %v, want %v", cookie.Expires, now.Add(2*time.Hour))
	}
	now = now.Add(2 * time.Hour)
	expiredRequest := requestWithCookie(cookie)
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(expiredRequest.Context(), expiredRequest, httptest.NewRecorder())); err != nil || active {
		t.Fatalf("absolute-expired session = (active=%t, err=%v), want inactive", active, err)
	}
}

func TestServiceStoreSecondFactorSettingsAreOptInAndProviderKeyed(t *testing.T) {
	ctx := context.Background()
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "mfa-settings@example.test", "mfa.settings", false)

	enabled, err := store.SecondFactorEnabled(ctx, account.ID, emailField)
	if err != nil || enabled {
		t.Fatalf("missing email MFA setting = (%t, %v), want disabled", enabled, err)
	}
	if err := store.SetSecondFactorEnabled(ctx, account.ID, emailField, true); !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("enable email MFA before verification = %v, want ErrEmailNotVerified", err)
	}
	if err := store.MarkEmailVerified(ctx, account.ID); err != nil {
		t.Fatalf("MarkEmailVerified(): %v", err)
	}
	if err := store.SetSecondFactorEnabled(ctx, account.ID, emailField, true); err != nil {
		t.Fatalf("enable email MFA: %v", err)
	}
	if err := store.SetSecondFactorEnabled(ctx, account.ID, "future-sms", true); err != nil {
		t.Fatalf("enable a distinct provider setting: %v", err)
	}
	for provider, want := range map[string]bool{emailField: true, "future-sms": true, "future-app": false} {
		got, err := store.SecondFactorEnabled(ctx, account.ID, provider)
		if err != nil || got != want {
			t.Errorf("SecondFactorEnabled(%q) = (%t, %v), want (%t, nil)", provider, got, err, want)
		}
	}

	token, err := NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateEmailMFAChallenge(ctx, TokenDigest(token.Value), account.ID, account.AuthVersion, strings.Repeat("v", 43), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create pending email MFA challenge: %v", err)
	}
	if err := store.SetSecondFactorEnabled(ctx, account.ID, emailField, false); err != nil {
		t.Fatalf("disable email MFA: %v", err)
	}
	if enabled, err := store.SecondFactorEnabled(ctx, account.ID, emailField); err != nil || enabled {
		t.Fatalf("disabled email MFA setting = (%t, %v), want disabled", enabled, err)
	}
	if enabled, err := store.SecondFactorEnabled(ctx, account.ID, "future-sms"); err != nil || !enabled {
		t.Fatalf("disabling email MFA changed another provider = (%t, %v), want enabled", enabled, err)
	}
	if _, _, err := store.ConsumeEmailMFAChallenge(ctx, TokenDigest(token.Value), strings.Repeat("v", 43), time.Now(), emailMFACodeMaxAttempts); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("pending challenge survived email MFA disable: %v", err)
	}
}

func TestServiceStorePasswordResetRevokesSessionAndTokens(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	config := defaultServiceStoreTestConfig()
	config.Now = func() time.Time { return now }
	_, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "reset@example.test", "reset.user", false)
	resetTokens := store.PasswordResetTokens()
	verifyTokens := store.EmailVerificationTokens()
	resetValue, err := resetTokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	mfaToken, err := NewOpaqueToken()
	if err != nil {
		t.Fatal(err)
	}
	mfaChallenges := store.EmailMFAChallenges()
	if err := mfaChallenges.CreateEmailMFAChallenge(context.Background(), TokenDigest(mfaToken.Value), account.ID, account.AuthVersion, strings.Repeat("v", 43), now.Add(time.Hour)); err != nil {
		t.Fatalf("create pending MFA challenge: %v", err)
	}
	verifyValue, err := verifyTokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "https://auth.example.test/", http.NoBody)
	response := httptest.NewRecorder()
	if err := store.EstablishBrowserSession(WithHTTPExchange(request.Context(), request, response), BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion, StartedAt: now, ExpiresAt: now.Add(12 * time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession(): %v", err)
	}
	sessionCookie := response.Result().Cookies()[0]

	var outstandingResetValue string
	if err := resetTokens.Consume(context.Background(), resetValue, now, func(ctx context.Context, subject string) error {
		var issueErr error
		outstandingResetValue, issueErr = resetTokens.Issue(ctx, subject, now.Add(time.Hour))
		if issueErr != nil {
			return issueErr
		}
		return store.UpdatePasswordAndRevokeAuth(ctx, subject, "new-password-hash")
	}); err != nil {
		t.Fatalf("password reset consume: %v", err)
	}
	updated, err := store.FindByID(context.Background(), account.ID)
	if err != nil || updated.PasswordHash != "new-password-hash" || updated.AuthVersion != account.AuthVersion+1 {
		t.Fatalf("password reset account state = (%#v, %v)", updated, err)
	}
	for name, tokens := range map[string]OneTimeTokens{"reset": resetTokens, "verification": verifyTokens} {
		value := resetValue
		if name == "verification" {
			value = verifyValue
		}
		if err := tokens.Consume(context.Background(), value, now, func(context.Context, string) error { return nil }); !errors.Is(err, ErrInvalidOneTimeToken) {
			t.Errorf("%s token survived password reset: %v", name, err)
		}
	}
	if err := resetTokens.Consume(context.Background(), outstandingResetValue, now, func(context.Context, string) error { return nil }); !errors.Is(err, ErrInvalidOneTimeToken) {
		t.Errorf("outstanding reset token survived password reset: %v", err)
	}
	if _, _, err := mfaChallenges.ConsumeEmailMFAChallenge(context.Background(), TokenDigest(mfaToken.Value), strings.Repeat("v", 43), now, emailMFACodeMaxAttempts); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Errorf("pending MFA challenge survived password reset: %v", err)
	}
	activeRequest := requestWithCookie(sessionCookie)
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(activeRequest.Context(), activeRequest, httptest.NewRecorder())); err != nil || active {
		t.Fatalf("session survived password reset: (active=%t, err=%v)", active, err)
	}
}

func TestServiceStorePasswordChangeAndSessionRevocationAreAtomic(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	config := defaultServiceStoreTestConfig()
	config.Now = func() time.Time { return now }
	db, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "atomic-change@example.test", "atomic.change", false)
	resetTokens := store.PasswordResetTokens()
	verificationTokens := store.EmailVerificationTokens()
	resetValue, err := resetTokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("issue reset token: %v", err)
	}
	verificationValue, err := verificationTokens.Issue(context.Background(), account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("issue verification token: %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), "GET", "https://auth.example.test/", http.NoBody)
	response := httptest.NewRecorder()
	if err := store.EstablishBrowserSession(WithHTTPExchange(request.Context(), request, response), BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion, StartedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession(): %v", err)
	}
	sessionCookie := response.Result().Cookies()[0]
	if err := db.Exec(`CREATE TRIGGER fail_session_revocation BEFORE DELETE ON auth_service_sessions BEGIN SELECT RAISE(ABORT, 'forced session revocation failure'); END`).Error; err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}

	if err := store.UpdatePasswordAndRevokeAuth(context.Background(), account.ID, "replacement-password-hash"); err == nil {
		t.Fatal("UpdatePasswordAndRevokeAuth() succeeded despite the forced session-revocation failure")
	}
	unchanged, err := store.FindByID(context.Background(), account.ID)
	if err != nil || unchanged.PasswordHash != account.PasswordHash || unchanged.AuthVersion != account.AuthVersion {
		t.Fatalf("failed password change altered account state: account=%#v err=%v", unchanged, err)
	}
	activeRequest := requestWithCookie(sessionCookie)
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(activeRequest.Context(), activeRequest, httptest.NewRecorder())); err != nil || !active {
		t.Fatalf("session after rolled-back password change = (active=%t, err=%v), want active", active, err)
	}
	for name, value := range map[string]string{"reset": resetValue, "verification": verificationValue} {
		var tokenCount int64
		if err := db.Model(&serviceStoreOneTimeToken{}).Where("digest = ?", TokenDigest(value)).Count(&tokenCount).Error; err != nil {
			t.Fatalf("count %s token after rollback: %v", name, err)
		}
		if tokenCount != 1 {
			t.Errorf("%s token rows after rollback = %d, want one", name, tokenCount)
		}
	}

	if err := db.Exec("DROP TRIGGER fail_session_revocation").Error; err != nil {
		t.Fatalf("drop failure trigger: %v", err)
	}
	if err := store.UpdatePasswordAndRevokeAuth(context.Background(), account.ID, "replacement-password-hash"); err != nil {
		t.Fatalf("UpdatePasswordAndRevokeAuth() after removing failure: %v", err)
	}
	updated, err := store.FindByID(context.Background(), account.ID)
	if err != nil || updated.PasswordHash != "replacement-password-hash" || updated.AuthVersion != account.AuthVersion+1 {
		t.Fatalf("successful password change state = (%#v, %v)", updated, err)
	}
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(activeRequest.Context(), activeRequest, httptest.NewRecorder())); err != nil || active {
		t.Fatalf("session after successful password change = (active=%t, err=%v), want inactive", active, err)
	}
	for name, value := range map[string]string{"reset": resetValue, "verification": verificationValue} {
		var tokenCount int64
		if err := db.Model(&serviceStoreOneTimeToken{}).Where("digest = ?", TokenDigest(value)).Count(&tokenCount).Error; err != nil {
			t.Fatalf("count %s token after password change: %v", name, err)
		}
		if tokenCount != 0 {
			t.Errorf("%s token rows after password change = %d, want zero", name, tokenCount)
		}
	}
}

func TestServiceStorePasswordResetRollsBackTokenOnPasswordUpdateFailure(t *testing.T) {
	ctx := context.Background()
	db, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "rollback@example.test", "rollback.user", false)
	tokens := store.PasswordResetTokens()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	token, err := tokens.Issue(ctx, account.ID, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Issue(): %v", err)
	}
	service, err := NewService(ServiceConfig{
		Accounts: store, Policy: store, BrowserSessions: store,
		BrowserSessionLifetime: func(context.Context, Account) (time.Duration, error) { return time.Hour, nil },
		PasswordResetTokens:    tokens, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService(): %v", err)
	}
	if err := db.Exec(`CREATE TRIGGER fail_password_update BEFORE UPDATE OF password_hash ON auth_service_accounts BEGIN SELECT RAISE(ABORT, 'forced password update failure'); END`).Error; err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}
	err = service.ResetPassword(ctx, token, "replacement-password", "replacement-password")
	if err == nil {
		t.Fatal("ResetPassword() succeeded despite the forced account update failure")
	}
	var persisted serviceStoreOneTimeToken
	if err := store.query(ctx).Where("digest = ? AND purpose = ?", TokenDigest(token), passwordResetPurpose).Take(&persisted).Error; err != nil {
		t.Fatalf("failed reset consumed its token: %v", err)
	}
	unchanged, err := store.FindByID(ctx, account.ID)
	if err != nil || unchanged.PasswordHash != account.PasswordHash || unchanged.AuthVersion != account.AuthVersion {
		t.Fatalf("failed reset changed account state: account=%#v err=%v", unchanged, err)
	}
	if err := db.Exec("DROP TRIGGER fail_password_update").Error; err != nil {
		t.Fatalf("drop failure trigger: %v", err)
	}
	if err := service.ResetPassword(ctx, token, "replacement-password", "replacement-password"); err != nil {
		t.Fatalf("ResetPassword() could not retry the unconsumed token: %v", err)
	}
	verified, err := store.FindByID(ctx, account.ID)
	if err != nil || !verified.EmailVerified {
		t.Fatalf("successful reset account state = (%#v, %v), want EmailVerified=true", verified, err)
	}
	if err := service.ResetPassword(ctx, token, "replacement-password", "replacement-password"); !errors.Is(err, ErrInvalidOneTimeToken) {
		t.Fatalf("second successful reset error = %v, want ErrInvalidOneTimeToken", err)
	}
}

func TestServiceStorePasswordResetVerifiesEmailAndRollsBackOnVerificationFailure(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	config := defaultServiceStoreTestConfig()
	config.EmailVerificationMode = VerificationRequired
	config.Now = func() time.Time { return now }
	db, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	emails := &memoryEmails{}
	service, err := NewService(ServiceConfig{
		Accounts: store, Policy: store, BrowserSessions: store,
		BrowserSessionLifetime: func(context.Context, Account) (time.Duration, error) { return time.Hour, nil },
		Emails:                 emails,
		PasswordResetTokens:    store.PasswordResetTokens(),
		EmailVerifyTokens:      store.EmailVerificationTokens(),
		Now:                    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService(): %v", err)
	}
	account, err := service.RegisterPassword(ctx, RegistrationAttempt{
		Email: "reset-verify@example.test", Username: "reset.verify", TermsAccepted: true,
	}, testPassword, testPassword)
	if err != nil {
		t.Fatalf("RegisterPassword(): %v", err)
	}
	verifyMessage, ok := emails.latest(EmailVerifyAddress)
	if !ok || verifyMessage.Token == "" {
		t.Fatal("registration did not issue a verification token")
	}
	if _, err := service.AuthenticatePassword(ctx, account.Email, testPassword); !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("AuthenticatePassword() before reset error = %v, want ErrEmailNotVerified", err)
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://auth.example.test/", http.NoBody)
	response := httptest.NewRecorder()
	if err := store.EstablishBrowserSession(WithHTTPExchange(request.Context(), request, response), BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion, StartedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession(): %v", err)
	}
	sessionCookie := response.Result().Cookies()[0]

	if err := service.RequestPasswordReset(ctx, account.Email); err != nil {
		t.Fatalf("RequestPasswordReset(): %v", err)
	}
	resetMessage, ok := emails.latest(EmailPasswordReset)
	if !ok || resetMessage.Token == "" {
		t.Fatal("RequestPasswordReset() did not issue a reset token")
	}

	if err := db.Exec(`CREATE TRIGGER fail_email_verify_update BEFORE UPDATE OF email_verified ON auth_service_accounts BEGIN SELECT RAISE(ABORT, 'forced email verification failure'); END`).Error; err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}
	if err := service.ResetPassword(ctx, resetMessage.Token, "replacement-password", "replacement-password"); err == nil {
		t.Fatal("ResetPassword() succeeded despite the forced email-verification update failure")
	}
	unchanged, err := store.FindByID(ctx, account.ID)
	if err != nil || unchanged.PasswordHash != account.PasswordHash || unchanged.AuthVersion != account.AuthVersion || unchanged.EmailVerified {
		t.Fatalf("failed reset altered account state: account=%#v err=%v", unchanged, err)
	}
	activeRequest := requestWithCookie(sessionCookie)
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(activeRequest.Context(), activeRequest, httptest.NewRecorder())); err != nil || !active {
		t.Fatalf("session after rolled-back reset = (active=%t, err=%v), want active", active, err)
	}
	for name, token := range map[string]string{"reset": resetMessage.Token, "verification": verifyMessage.Token} {
		var tokenCount int64
		if err := db.Model(&serviceStoreOneTimeToken{}).Where("digest = ?", TokenDigest(token)).Count(&tokenCount).Error; err != nil {
			t.Fatalf("count %s token after rollback: %v", name, err)
		}
		if tokenCount != 1 {
			t.Errorf("%s token rows after rollback = %d, want one", name, tokenCount)
		}
	}

	if err := db.Exec("DROP TRIGGER fail_email_verify_update").Error; err != nil {
		t.Fatalf("drop failure trigger: %v", err)
	}
	if err := service.ResetPassword(ctx, resetMessage.Token, "replacement-password", "replacement-password"); err != nil {
		t.Fatalf("ResetPassword() retry after removing failure: %v", err)
	}
	verified, err := store.FindByID(ctx, account.ID)
	if err != nil || !verified.EmailVerified || verified.AuthVersion != account.AuthVersion+1 {
		t.Fatalf("account after reset = (%#v, %v), want verified with incremented auth version", verified, err)
	}
	if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(activeRequest.Context(), activeRequest, httptest.NewRecorder())); err != nil || active {
		t.Fatalf("session after successful reset = (active=%t, err=%v), want inactive", active, err)
	}
	if err := service.VerifyEmail(ctx, verifyMessage.Token); !errors.Is(err, ErrInvalidOneTimeToken) {
		t.Fatalf("old verification token after reset error = %v, want ErrInvalidOneTimeToken", err)
	}
	if _, err := service.AuthenticatePassword(ctx, account.Email, "replacement-password"); err != nil {
		t.Fatalf("AuthenticatePassword() after reset: %v", err)
	}

	if err := service.RequestPasswordReset(ctx, account.Email); err != nil {
		t.Fatalf("second RequestPasswordReset() for verified account: %v", err)
	}
	secondReset, ok := emails.latest(EmailPasswordReset)
	if !ok || secondReset.Token == "" || secondReset.Token == resetMessage.Token {
		t.Fatal("second RequestPasswordReset() did not issue a fresh reset token")
	}
	if err := service.ResetPassword(ctx, secondReset.Token, "second-replacement-password", "second-replacement-password"); err != nil {
		t.Fatalf("second ResetPassword() for already-verified account: %v", err)
	}
	stillVerified, err := store.FindByID(ctx, account.ID)
	if err != nil || !stillVerified.EmailVerified || stillVerified.AuthVersion != verified.AuthVersion+1 {
		t.Fatalf("account after second reset = (%#v, %v)", stillVerified, err)
	}
}

func requestWithCookie(cookie *http.Cookie) *http.Request {
	request := httptest.NewRequestWithContext(context.Background(), "GET", "https://auth.example.test/", http.NoBody)
	request.AddCookie(cookie)
	return request
}
