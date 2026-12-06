package auth_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/nexssp/kernel/action"
	"github.com/nexssp/testkit"
	"github.com/nexssp/transport/thttp"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/nexssp/auth"
)

func setupAuthSuite(t *testing.T) (*testkit.Suite, *gorm.DB) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	dbLogger := logger.Default.LogMode(logger.Silent)
	db, _ := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: dbLogger})
	store, _ := auth.NewGORMStore(db)

	cfg := auth.Config{
		Store:               store,
		Emailer:             auth.NoopEmailer{},
		Env:                 "test",
		BaseURL:             "http://localhost",
		AccessTTL:           15 * time.Minute,
		RefreshTTL:          24 * time.Hour,
		LoginRateLimitRPS:   1000,
		LoginRateLimitBurst: 1000,
		DesktopMode:         true,
	}

	plugin, _ := auth.New(cfg)

	protectedAction := action.New("admin.dashboard", func(_ context.Context, _ struct{}) (string, error) {
		return "welcome_admin", nil
	}).RequireRole("admin").Route(thttp.GET("/api/admin")).Build()

	tr := thttp.New(":0").Use(plugin.Protect())
	tr.Mount(plugin.Actions())
	tr.Mount([]action.AnyAction{protectedAction})

	return testkit.NewWithHandler(t, tr.Handler()), db
}

func TestLegacyPluginRequiresExplicitDevelopmentOrTestEnvironment(t *testing.T) {
	for _, environment := range []string{"", "staging", "production"} {
		t.Run(environment, func(t *testing.T) {
			if _, err := auth.New(auth.Config{Env: environment}); err == nil {
				t.Fatalf("auth.New accepted environment %q", environment)
			}
		})
	}
}

func TestAuth_RegisterAndLogin(t *testing.T) {
	t.Parallel()
	suite, db := setupAuthSuite(t)
	defer func() { sqlDB, _ := db.DB(); sqlDB.Close() }()

	suite.POST("/auth/register", map[string]string{
		"email":    "test@nexss.dev",
		"password": "SuperSecretPassword123!",
	}).Do().ExpectCreated()

	// Correct login -> 201 Created
	res := suite.POST("/auth/login", map[string]string{
		"email":    "test@nexss.dev",
		"password": "SuperSecretPassword123!",
	}).Do().ExpectOK()

	var body struct {
		Token struct {
			Access string `json:"access_token"`
		} `json:"token"`
		User struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	res.Into(&body)

	if body.Token.Access == "" {
		t.Fatal("Login did not return an access token")
	}

	// Wrong password -> 401
	suite.POST("/auth/login", map[string]string{
		"email":    "test@nexss.dev",
		"password": "WrongPassword",
	}).Do().ExpectUnauthorized()
}

func TestAuth_RBACAndProtection(t *testing.T) {
	t.Parallel()
	suite, db := setupAuthSuite(t)
	defer func() { sqlDB, _ := db.DB(); sqlDB.Close() }()

	suite.POST("/auth/register", map[string]string{"email": "standard@nexss.dev", "password": "Password123!"}).Do().ExpectCreated()

	res := suite.POST("/auth/login", map[string]string{"email": "standard@nexss.dev", "password": "Password123!"}).Do().ExpectOK()
	var standardToken struct {
		Token struct {
			Access string `json:"access_token"`
		} `json:"token"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	res.Into(&standardToken)

	if standardToken.User.ID == "" {
		t.Fatal("user id is empty after login")
	}

	// Admin route without token fails
	suite.GET("/api/admin").Do().ExpectForbidden()

	// Admin route with standard user token fails
	suite.WithGlobalBearerToken(standardToken.Token.Access).GET("/api/admin").Do().ExpectForbidden()

	// Promote user to admin directly in DB
	if err := db.Create(&auth.RoleModel{UserID: standardToken.User.ID, Role: "admin"}).Error; err != nil {
		t.Fatalf("failed to promote user to admin: %v", err)
	}

	// Re-login to get updated claims
	res2 := suite.POST("/auth/login", map[string]string{"email": "standard@nexss.dev", "password": "Password123!"}).Do().ExpectOK()
	var adminToken struct {
		Token struct {
			Access string `json:"access_token"`
		} `json:"token"`
	}
	res2.Into(&adminToken)

	if adminToken.Token.Access == "" {
		t.Fatal("admin token access is empty")
	}

	// Admin route succeeds!
	suite.WithGlobalBearerToken(adminToken.Token.Access).GET("/api/admin").Do().ExpectOK().ContainsString("welcome_admin")
}

func TestAuth_TenantMustBeMemberAtLoginAndRefresh(t *testing.T) {
	t.Parallel()
	suite, db := setupAuthSuite(t)
	defer func() { sqlDB, _ := db.DB(); sqlDB.Close() }()

	const email = "tenant-user@nexss.dev"
	const password = "Password123!"
	suite.POST("/auth/register", map[string]string{"email": email, "password": password}).Do().ExpectCreated()

	initial := suite.POST("/auth/login", map[string]string{"email": email, "password": password}).Do().ExpectOK()
	var initialBody struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	initial.Into(&initialBody)
	if initialBody.User.ID == "" {
		t.Fatal("login returned an empty user ID")
	}

	if err := db.Create(&auth.TenantMemberModel{UserID: initialBody.User.ID, TenantID: "tenant-alpha", Role: "tenant-admin"}).Error; err != nil {
		t.Fatalf("create tenant membership: %v", err)
	}

	// The client cannot choose an arbitrary tenant while logging in.
	suite.POST("/auth/login", map[string]string{
		"email": email, "password": password, "tenant_id": "tenant-beta",
	}).Do().ExpectForbidden()

	// A permitted tenant is included in the issued session.
	login := suite.POST("/auth/login", map[string]string{
		"email": email, "password": password, "tenant_id": "tenant-alpha",
	}).Do().ExpectOK()
	var loginBody struct {
		Token struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		} `json:"token"`
	}
	login.Into(&loginBody)
	parsed, err := auth.VerifyToken(loginBody.Token.Access)
	if err != nil {
		t.Fatalf("verify access token: %v", err)
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatalf("token claims type = %T, want jwt.MapClaims", parsed.Claims)
	}
	if got, _ := claims["ten"].(string); got != "tenant-alpha" {
		t.Fatalf("access token tenant = %q, want tenant-alpha", got)
	}

	// Revoking membership blocks future refreshes for the token's tenant.
	if err := db.Where("user_id = ? AND tenant_id = ?", initialBody.User.ID, "tenant-alpha").Delete(&auth.TenantMemberModel{}).Error; err != nil {
		t.Fatalf("remove tenant membership: %v", err)
	}
	suite.POST("/auth/refresh", map[string]string{"refresh_token": loginBody.Token.Refresh}).Do().ExpectForbidden()
}

func TestAuth_RefreshTokenUsesConfiguredTTL(t *testing.T) {
	t.Parallel()
	suite, db := setupAuthSuite(t)
	defer func() { sqlDB, _ := db.DB(); sqlDB.Close() }()

	suite.POST("/auth/register", map[string]string{"email": "refresh-ttl@nexss.dev", "password": "Password123!"}).Do().ExpectCreated()
	res := suite.POST("/auth/login", map[string]string{"email": "refresh-ttl@nexss.dev", "password": "Password123!"}).Do().ExpectOK()
	var body struct {
		Token struct {
			Refresh string `json:"refresh_token"`
		} `json:"token"`
	}
	res.Into(&body)

	parsed, err := auth.VerifyToken(body.Token.Refresh)
	if err != nil {
		t.Fatalf("verify refresh token: %v", err)
	}
	exp, ok := parsed.Claims.(jwt.MapClaims)["exp"].(float64)
	if !ok {
		t.Fatal("refresh token is missing a numeric exp claim")
	}
	remaining := time.Until(time.Unix(int64(exp), 0))
	if remaining < 23*time.Hour || remaining > 25*time.Hour {
		t.Fatalf("refresh token remaining TTL = %s, want approximately 24h", remaining)
	}
}

func TestAuth_RefreshRejectsAccessToken(t *testing.T) {
	t.Parallel()
	suite, db := setupAuthSuite(t)
	defer func() { sqlDB, _ := db.DB(); sqlDB.Close() }()

	suite.POST("/auth/register", map[string]string{"email": "refresh-purpose@nexss.dev", "password": "Password123!"}).Do().ExpectCreated()
	res := suite.POST("/auth/login", map[string]string{"email": "refresh-purpose@nexss.dev", "password": "Password123!"}).Do().ExpectOK()
	var body struct {
		Token struct {
			Access string `json:"access_token"`
		} `json:"token"`
	}
	res.Into(&body)
	if body.Token.Access == "" {
		t.Fatal("login returned an empty access token")
	}
	suite.POST("/auth/refresh", map[string]string{"refresh_token": body.Token.Access}).Do().ExpectUnauthorized()
}

func TestNewGORMStoreRejectsNilDatabase(t *testing.T) {
	store, err := auth.NewGORMStore(nil)
	if err == nil || store != nil {
		t.Fatalf("NewGORMStore(nil) = (%v, %v), want a configuration error", store, err)
	}
}

func TestGORMStore_ActionTokensAreHashedAtRest(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "tokens.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}

	ctx := context.Background()
	const rawReset = "reset-bearer-token-that-must-not-be-stored"
	if err := store.CreateResetToken(ctx, "user-1", rawReset, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create reset token: %v", err)
	}
	var stored auth.ActionTokenModel
	if err := db.Where("type = ?", "reset").First(&stored).Error; err != nil {
		t.Fatalf("read stored reset token: %v", err)
	}
	if stored.Token == rawReset {
		t.Fatal("reset bearer token was persisted in plaintext")
	}
	if userID, err := store.GetResetToken(ctx, rawReset); err != nil || userID != "user-1" {
		t.Fatalf("hashed reset token lookup = (%q, %v), want (user-1, nil)", userID, err)
	}
	if err := store.DeleteResetToken(ctx, rawReset); err != nil {
		t.Fatalf("delete reset token: %v", err)
	}
	if _, err := store.GetResetToken(ctx, rawReset); err == nil {
		t.Fatal("deleted reset token remained valid")
	}
}

func TestGORMStore_ConsumesVerificationTokenAtomically(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "verification.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	consumer, ok := any(store).(auth.VerificationTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement VerificationTokenConsumer")
	}

	ctx := context.Background()
	token := "account-1:123456"
	if err := store.CreateVerificationToken(ctx, "account-1", token, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := consumer.ConsumeVerificationToken(ctx, "account-2", token); err == nil {
		t.Fatal("verification token was consumed for the wrong user")
	}
	if err := consumer.ConsumeVerificationToken(ctx, "account-1", token); err != nil {
		t.Fatalf("consume valid verification token: %v", err)
	}
	if err := consumer.ConsumeVerificationToken(ctx, "account-1", token); err == nil {
		t.Fatal("verification token was consumed more than once")
	}
}

func TestGORMStore_RotatesRefreshTokenOnceUnderConcurrency(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "rotate.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	ctx := context.Background()
	if err := store.CreateUser(ctx, &auth.User{ID: "user-rotate", Email: "rotate@example.test", Password: []byte("old")}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateRefreshToken(ctx, "user-rotate", "old-refresh", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rotator, ok := any(store).(auth.RefreshTokenRotator)
	if !ok {
		t.Fatal("GORMStore does not implement RefreshTokenRotator")
	}

	const attempts = 12
	errs := make(chan error, attempts)
	var wait sync.WaitGroup
	for i := range attempts {
		wait.Add(1)
		go func(i int) {
			defer wait.Done()
			_, err := rotator.RotateRefreshToken(ctx, "old-refresh", fmt.Sprintf("replacement-%d", i), time.Now().Add(time.Hour))
			errs <- err
		}(i)
	}
	wait.Wait()
	close(errs)
	successes := 0
	for err := range errs {
		if err == nil {
			successes++
		} else if !errors.Is(err, auth.ErrInvalidRefreshToken) {
			t.Fatalf("unexpected rotation error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("successful rotations = %d, want exactly one", successes)
	}
	if _, err := store.ValidateRefreshToken(ctx, "old-refresh"); err == nil {
		t.Fatal("old refresh token remained valid after rotation")
	}
}

func TestGORMStore_ResetAndVerificationTransitionsAreAtomic(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "lifecycle.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	ctx := context.Background()
	resetUser := &auth.User{ID: "user-reset", Email: "reset@example.test", Password: []byte("old-hash")}
	if err := store.CreateUser(ctx, resetUser); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateRefreshToken(ctx, resetUser.ID, "reset-refresh", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateResetToken(ctx, resetUser.ID, "reset-once", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateResetToken(ctx, resetUser.ID, "reset-second", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVerificationToken(ctx, resetUser.ID, "pending-mfa-code", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	resetter, ok := any(store).(auth.PasswordResetTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement PasswordResetTokenConsumer")
	}
	if err := resetter.ResetPasswordWithToken(ctx, "reset-once", func() ([]byte, error) { return []byte("new-hash"), nil }, time.Now()); err != nil {
		t.Fatalf("atomic password reset: %v", err)
	}
	updated, err := store.GetUserByID(ctx, resetUser.ID)
	if err != nil || string(updated.Password) != "new-hash" {
		t.Fatalf("updated password = %q, err=%v", updated.Password, err)
	}
	if _, err := store.ValidateRefreshToken(ctx, "reset-refresh"); err == nil {
		t.Fatal("password reset did not revoke prior refresh token")
	}
	if _, err := store.GetResetToken(ctx, "reset-second"); err == nil {
		t.Fatal("password reset did not revoke the account's other reset token")
	}
	if _, err := store.GetVerificationToken(ctx, "pending-mfa-code"); err == nil {
		t.Fatal("password reset did not invalidate pending verification/MFA code")
	}
	if err := resetter.ResetPasswordWithToken(ctx, "reset-once", func() ([]byte, error) { return []byte("replay"), nil }, time.Now()); !errors.Is(err, auth.ErrInvalidResetToken) {
		t.Fatalf("reset replay error = %v, want ErrInvalidResetToken", err)
	}

	verifyUser := &auth.User{ID: "user-verify", Email: "verify@example.test", Password: []byte("hash")}
	if err := store.CreateUser(ctx, verifyUser); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateRefreshToken(ctx, verifyUser.ID, "verify-refresh", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVerificationToken(ctx, verifyUser.ID, "verify-once", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	verifier, ok := any(store).(auth.EmailVerificationTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement EmailVerificationTokenConsumer")
	}
	verified, err := verifier.ConfirmEmailWithToken(ctx, "verify-once", time.Now())
	if err != nil || !verified.Verified {
		t.Fatalf("email verification result = %+v, err=%v", verified, err)
	}
	if _, err := store.ValidateRefreshToken(ctx, "verify-refresh"); err == nil {
		t.Fatal("email verification did not revoke prior refresh token")
	}
	if _, err := verifier.ConfirmEmailWithToken(ctx, "verify-once", time.Now()); !errors.Is(err, auth.ErrInvalidVerificationToken) {
		t.Fatalf("verification replay error = %v, want ErrInvalidVerificationToken", err)
	}
}

func TestGORMStore_FailedResetRollsBackTokenConsumption(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "rollback.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	ctx := context.Background()
	if err := store.CreateResetToken(ctx, "missing-user", "rollback-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	resetter, ok := any(store).(auth.PasswordResetTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement PasswordResetTokenConsumer")
	}
	if err := resetter.ResetPasswordWithToken(ctx, "rollback-token", func() ([]byte, error) { return []byte("hash"), nil }, time.Now()); !errors.Is(err, auth.ErrAccountNotFound) {
		t.Fatalf("reset missing account error = %v, want ErrAccountNotFound", err)
	}
	if userID, err := store.GetResetToken(ctx, "rollback-token"); err != nil || userID != "missing-user" {
		t.Fatalf("failed transaction consumed reset token: userID=%q err=%v", userID, err)
	}
}

func TestGORMStore_ResetHashesOnlyAfterTokenValidationAndRollsBackHashFailure(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "hash-callback.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user := &auth.User{ID: "user-hash-callback", Email: "hash-callback@example.test", Password: []byte("old-hash")}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateResetToken(ctx, user.ID, "hash-callback-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	resetter, ok := any(store).(auth.PasswordResetTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement PasswordResetTokenConsumer")
	}
	called := false
	hashPassword := func() ([]byte, error) {
		called = true
		return nil, errors.New("simulated hash failure")
	}
	if err := resetter.ResetPasswordWithToken(ctx, "not-a-valid-token", hashPassword, time.Now()); !errors.Is(err, auth.ErrInvalidResetToken) {
		t.Fatalf("invalid reset token error = %v, want ErrInvalidResetToken", err)
	}
	if called {
		t.Fatal("password hashing ran before reset-token validation")
	}
	if err := resetter.ResetPasswordWithToken(ctx, "hash-callback-token", hashPassword, time.Now()); err == nil {
		t.Fatal("reset succeeded despite a simulated password-hash failure")
	}
	if !called {
		t.Fatal("password hashing callback was not called for a valid reset token")
	}
	if userID, err := store.GetResetToken(ctx, "hash-callback-token"); err != nil || userID != user.ID {
		t.Fatalf("hash failure consumed reset token: userID=%q err=%v", userID, err)
	}
	updated, err := store.GetUserByID(ctx, user.ID)
	if err != nil || string(updated.Password) != "old-hash" {
		t.Fatalf("hash failure changed stored password: user=%+v err=%v", updated, err)
	}
}

func TestGORMStore_ResetRequiresAffectedUserRow(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "deleted-user.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user := &auth.User{ID: "user-deleted-during-reset", Email: "deleted-during-reset@example.test", Password: []byte("old-hash")}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateResetToken(ctx, user.ID, "deleted-user-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER delete_reset_user_before_update BEFORE UPDATE ON auth_users BEGIN DELETE FROM auth_users WHERE id = OLD.id; SELECT RAISE(IGNORE); END").Error; err != nil {
		t.Fatal(err)
	}
	resetter, ok := any(store).(auth.PasswordResetTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement PasswordResetTokenConsumer")
	}
	if err := resetter.ResetPasswordWithToken(ctx, "deleted-user-token", func() ([]byte, error) { return []byte("new-hash"), nil }, time.Now()); !errors.Is(err, auth.ErrAccountNotFound) {
		t.Fatalf("zero-row password update error = %v, want ErrAccountNotFound", err)
	}
	if userID, err := store.GetResetToken(ctx, "deleted-user-token"); err != nil || userID != user.ID {
		t.Fatalf("zero-row update consumed reset token: userID=%q err=%v", userID, err)
	}
	updated, err := store.GetUserByID(ctx, user.ID)
	if err != nil || string(updated.Password) != "old-hash" {
		t.Fatalf("failed reset did not roll back concurrent deletion: user=%+v err=%v", updated, err)
	}
}

func TestGORMStore_ResetAcceptsMySQLStyleNoOpUpdate(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "reset-noop.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user := &auth.User{
		ID: "user-reset-noop", Email: "reset-noop@example.test", Password: []byte("same-hash"),
		UpdatedAt: time.Date(2026, time.December, 6, 20, 30, 0, 0, time.UTC),
	}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	existing, err := store.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateResetToken(ctx, user.ID, "reset-noop-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER ignore_reset_noop_update BEFORE UPDATE ON auth_users BEGIN SELECT RAISE(IGNORE); END").Error; err != nil {
		t.Fatal(err)
	}
	result := db.Model(&auth.UserModel{}).Where("id = ?", user.ID).Updates(map[string]any{
		"password": existing.Password, "updated_at": existing.UpdatedAt,
	})
	if result.Error != nil || result.RowsAffected != 0 {
		t.Fatalf("SQLite no-op simulation = (rows=%d, err=%v), want zero affected rows", result.RowsAffected, result.Error)
	}
	resetter, ok := any(store).(auth.PasswordResetTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement PasswordResetTokenConsumer")
	}
	if err := resetter.ResetPasswordWithToken(ctx, "reset-noop-token", func() ([]byte, error) {
		return existing.Password, nil
	}, existing.UpdatedAt); err != nil {
		t.Fatalf("reset with unchanged password/timestamp: %v", err)
	}
	if _, err := store.GetResetToken(ctx, "reset-noop-token"); err == nil {
		t.Fatal("successful no-op reset did not consume reset token")
	}
	ignoredUser := &auth.User{ID: "user-reset-ignored", Email: "reset-ignored@example.test", Password: []byte("old-hash")}
	if err := store.CreateUser(ctx, ignoredUser); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateResetToken(ctx, ignoredUser.ID, "reset-ignored-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := resetter.ResetPasswordWithToken(ctx, "reset-ignored-token", func() ([]byte, error) {
		return []byte("new-hash"), nil
	}, time.Now()); err == nil {
		t.Fatal("reset succeeded although the ignored update did not store the requested hash")
	}
	if userID, err := store.GetResetToken(ctx, "reset-ignored-token"); err != nil || userID != ignoredUser.ID {
		t.Fatalf("ignored update consumed reset token: userID=%q err=%v", userID, err)
	}
}

func TestGORMStore_ConfirmEmailAcceptsNoOpUpdateWhenAccountExists(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "confirm-noop.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	updatedAt := time.Date(2026, time.December, 6, 20, 0, 0, 0, time.UTC)
	user := &auth.User{ID: "user-confirm-noop", Email: "confirm-noop@example.test", Password: []byte("hash"), Verified: true, UpdatedAt: updatedAt}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVerificationToken(ctx, user.ID, "confirm-noop-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER ignore_email_confirmation_update BEFORE UPDATE ON auth_users BEGIN SELECT RAISE(IGNORE); END").Error; err != nil {
		t.Fatal(err)
	}
	verifier, ok := any(store).(auth.EmailVerificationTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement EmailVerificationTokenConsumer")
	}
	confirmed, err := verifier.ConfirmEmailWithToken(ctx, "confirm-noop-token", updatedAt)
	if err != nil || confirmed == nil || !confirmed.Verified {
		t.Fatalf("no-op email confirmation = (%+v, %v), want existing verified account", confirmed, err)
	}
}

func TestGORMStore_ConfirmEmailRejectsSkippedUpdateForUnverifiedAccount(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "confirm-skipped.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store, err := auth.NewGORMStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	user := &auth.User{ID: "user-confirm-skipped", Email: "confirm-skipped@example.test", Password: []byte("hash")}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVerificationToken(ctx, user.ID, "confirm-skipped-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TRIGGER ignore_unverified_confirmation BEFORE UPDATE ON auth_users BEGIN SELECT RAISE(IGNORE); END").Error; err != nil {
		t.Fatal(err)
	}
	verifier, ok := any(store).(auth.EmailVerificationTokenConsumer)
	if !ok {
		t.Fatal("GORMStore does not implement EmailVerificationTokenConsumer")
	}
	confirmed, err := verifier.ConfirmEmailWithToken(ctx, "confirm-skipped-token", time.Now())
	if err == nil || confirmed != nil {
		t.Fatalf("skipped confirmation = (%+v, %v), want error and rollback", confirmed, err)
	}
	if userID, err := store.GetVerificationToken(ctx, "confirm-skipped-token"); err != nil || userID != user.ID {
		t.Fatalf("skipped confirmation consumed token: userID=%q err=%v", userID, err)
	}
	unchanged, err := store.GetUserByID(ctx, user.ID)
	if err != nil || unchanged.Verified {
		t.Fatalf("skipped confirmation changed account verification state: user=%+v err=%v", unchanged, err)
	}
}

func TestMemoryStore_ResetHashFailureRestoresToken(t *testing.T) {
	store := auth.NewMemoryStore()
	ctx := context.Background()
	user := &auth.User{ID: "memory-reset-user", Email: "memory-reset@example.test", Password: []byte("old-hash")}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateResetToken(ctx, user.ID, "memory-reset-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	resetter, ok := store.(auth.PasswordResetTokenConsumer)
	if !ok {
		t.Fatal("memory store does not implement PasswordResetTokenConsumer")
	}
	hashErr := errors.New("simulated hash failure")
	if err := resetter.ResetPasswordWithToken(ctx, "memory-reset-token", func() ([]byte, error) {
		return nil, hashErr
	}, time.Now()); !errors.Is(err, hashErr) {
		t.Fatalf("reset hash error = %v, want simulated hash failure", err)
	}
	if userID, err := store.GetResetToken(ctx, "memory-reset-token"); err != nil || userID != user.ID {
		t.Fatalf("failed hash consumed memory reset token: userID=%q err=%v", userID, err)
	}
	updated, err := store.GetUserByID(ctx, user.ID)
	if err != nil || string(updated.Password) != "old-hash" {
		t.Fatalf("failed hash changed memory password: user=%+v err=%v", updated, err)
	}
}
