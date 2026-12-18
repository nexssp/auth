package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"
)

type serviceStoreConformanceBackend struct {
	openStore                   func(*testing.T, ServiceStoreConfig) (*gorm.DB, *ServiceStore)
	installSessionDeleteFailure func(*testing.T, *gorm.DB) func()
}

func TestServiceStoreSQLiteConformance(t *testing.T) {
	runServiceStoreConformanceSuite(t, serviceStoreConformanceBackend{
		openStore:                   newServiceStoreTest,
		installSessionDeleteFailure: installSQLiteSessionDeleteFailure,
	})
}

func runServiceStoreConformanceSuite(t *testing.T, backend serviceStoreConformanceBackend) {
	t.Helper()

	t.Run("concurrent registration enforces unique identity", func(t *testing.T) {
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
				db, store := backend.openStore(t, defaultServiceStoreTestConfig())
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
	})

	t.Run("one-time token is single-use under concurrency", func(t *testing.T) {
		_, store := backend.openStore(t, defaultServiceStoreTestConfig())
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
	})

	t.Run("password change and session revocation are atomic", func(t *testing.T) {
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		config := defaultServiceStoreTestConfig()
		config.Now = func() time.Time { return now }
		db, store := backend.openStore(t, config)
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
		request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://auth.example.test/", http.NoBody)
		response := httptest.NewRecorder()
		if err := store.EstablishBrowserSession(WithHTTPExchange(request.Context(), request, response), BrowserSession{
			Subject: account.ID, AuthVersion: account.AuthVersion, StartedAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("EstablishBrowserSession(): %v", err)
		}
		sessionCookie := response.Result().Cookies()[0]
		removeFailure := backend.installSessionDeleteFailure(t, db)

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

		removeFailure()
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
	})

	t.Run("password reset verifies saved email atomically", func(t *testing.T) {
		ctx := t.Context()
		now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
		config := defaultServiceStoreTestConfig()
		config.EmailVerificationMode = VerificationRequired
		config.Now = func() time.Time { return now }
		db, store := backend.openStore(t, config)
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
			Email: "conformance-reset@example.test", Username: "conformance.reset", TermsAccepted: true,
		}, testPassword, testPassword)
		if err != nil {
			t.Fatalf("RegisterPassword(): %v", err)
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
		removeFailure := backend.installSessionDeleteFailure(t, db)
		if err := service.ResetPassword(ctx, resetMessage.Token, "replacement-password", "replacement-password"); err == nil {
			t.Fatal("ResetPassword() succeeded despite the forced session-revocation failure")
		}
		unchanged, err := store.FindByID(ctx, account.ID)
		if err != nil || unchanged.EmailVerified || unchanged.AuthVersion != account.AuthVersion {
			t.Fatalf("rolled-back ResetPassword() altered account: account=%#v err=%v", unchanged, err)
		}
		removeFailure()
		if err := service.ResetPassword(ctx, resetMessage.Token, "replacement-password", "replacement-password"); err != nil {
			t.Fatalf("ResetPassword() retry after removing failure: %v", err)
		}
		verified, err := store.FindByID(ctx, account.ID)
		if err != nil || !verified.EmailVerified || verified.AuthVersion != account.AuthVersion+1 {
			t.Fatalf("verified account state after reset = (%#v, %v)", verified, err)
		}
		activeRequest := requestWithCookie(sessionCookie)
		if _, active, err := store.CurrentBrowserSession(WithHTTPExchange(activeRequest.Context(), activeRequest, httptest.NewRecorder())); err != nil || active {
			t.Fatalf("session after reset = (active=%t, err=%v), want inactive", active, err)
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
			t.Fatalf("verified account state after second reset = (%#v, %v)", stillVerified, err)
		}
	})
}

func installSQLiteSessionDeleteFailure(t *testing.T, db *gorm.DB) func() {
	t.Helper()
	if err := db.Exec(`CREATE TRIGGER fail_session_revocation BEFORE DELETE ON auth_service_sessions BEGIN SELECT RAISE(ABORT, 'forced session revocation failure'); END`).Error; err != nil {
		t.Fatalf("create SQLite failure trigger: %v", err)
	}
	return func() {
		if err := db.Exec("DROP TRIGGER fail_session_revocation").Error; err != nil {
			t.Errorf("drop SQLite failure trigger: %v", err)
		}
	}
}
