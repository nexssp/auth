package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	sqlite3 "github.com/mattn/go-sqlite3"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	passwordResetPurpose     = "password_reset"
	emailVerificationPurpose = "email_verification"
)

// ServiceStoreConfig contains host-selected authentication policy and browser
// session limits. Insecure cookies require the explicit AllowInsecureCookies
// development/test opt-in; production cookies are Secure by default.
type ServiceStoreConfig struct {
	EmailVerificationMode         EmailVerificationMode
	RegistrationEnabled           bool
	TermsRequired                 bool
	RejectUnconfiguredInviteCodes bool
	SessionCookieName             string
	SessionCookieSecure           bool
	AllowInsecureCookies          bool
	SessionAbsoluteLife           time.Duration
	SessionIdleLife               time.Duration
	Now                           func() time.Time
}

// AccountAlreadyExistsError is returned when an account email or username
// violates a database uniqueness constraint.
type AccountAlreadyExistsError struct {
	Field string
}

func (err *AccountAlreadyExistsError) Error() string {
	if err == nil || err.Field == "" {
		return ErrAccountAlreadyExists.Error()
	}
	return "account already exists: " + err.Field
}

func (*AccountAlreadyExistsError) Unwrap() error { return ErrAccountAlreadyExists }

type serviceStoreContextKey struct{}

type serviceStoreAccount struct {
	ID            string `gorm:"column:id;primaryKey;type:varchar(36)"`
	Email         string `gorm:"column:email;not null;uniqueIndex:idx_auth_accounts_email"`
	Username      string `gorm:"column:username;not null;uniqueIndex:idx_auth_accounts_username,where:username <> ''"`
	PasswordHash  string `gorm:"column:password_hash;not null"`
	EmailVerified bool   `gorm:"column:email_verified;not null"`
	AuthVersion   uint64 `gorm:"column:auth_version;not null;default:0"`
}

type serviceStoreAccountSummary struct {
	ID            string `gorm:"column:id"`
	Email         string `gorm:"column:email"`
	Username      string `gorm:"column:username"`
	EmailVerified bool   `gorm:"column:email_verified"`
}

func (serviceStoreAccount) TableName() string { return "auth_service_accounts" }

type serviceStoreSession struct {
	Digest      string    `gorm:"column:digest;primaryKey;type:char(64)"`
	Subject     string    `gorm:"column:subject;not null;index:idx_auth_sessions_subject"`
	AuthVersion uint64    `gorm:"column:auth_version;not null"`
	StartedAt   time.Time `gorm:"column:started_at;not null"`
	ExpiresAt   time.Time `gorm:"column:expires_at;not null;index:idx_auth_sessions_expiry"`
	LastSeenAt  time.Time `gorm:"column:last_seen_at;not null"`
}

func (serviceStoreSession) TableName() string { return "auth_service_sessions" }

type serviceStoreOneTimeToken struct {
	Digest    string    `gorm:"column:digest;primaryKey;type:char(64)"`
	Purpose   string    `gorm:"column:purpose;primaryKey;type:varchar(32)"`
	Subject   string    `gorm:"column:subject;not null;index:idx_auth_tokens_subject_purpose,priority:1"`
	ExpiresAt time.Time `gorm:"column:expires_at;not null;index:idx_auth_tokens_expiry"`
}

func (serviceStoreOneTimeToken) TableName() string { return "auth_service_one_time_tokens" }

type serviceStoreEmailMFAChallenge struct {
	Digest      string    `gorm:"column:digest;primaryKey;type:char(64)"`
	Subject     string    `gorm:"column:subject;not null;uniqueIndex:idx_auth_email_mfa_subject"`
	AuthVersion uint64    `gorm:"column:auth_version;not null"`
	Verifier    string    `gorm:"column:verifier;not null;type:varchar(64)"`
	Attempts    int       `gorm:"column:attempts;not null;default:0"`
	ExpiresAt   time.Time `gorm:"column:expires_at;not null;index:idx_auth_email_mfa_expiry"`
}

func (serviceStoreEmailMFAChallenge) TableName() string { return "auth_service_email_mfa_challenges" }

type serviceStoreSecondFactorSetting struct {
	Subject  string `gorm:"column:subject;primaryKey;type:varchar(36)"`
	Provider string `gorm:"column:provider;primaryKey;type:varchar(32)"`
	Enabled  bool   `gorm:"column:enabled;not null;default:false"`
}

func (serviceStoreSecondFactorSetting) TableName() string {
	return "auth_service_second_factor_settings"
}

// ServiceStore adapts GORM persistence to the modern Service interfaces. It
// deliberately does not migrate on construction; callers must invoke Migrate.
type ServiceStore struct {
	db     *gorm.DB
	config ServiceStoreConfig
}

var cookieNamePattern = regexp.MustCompile(`^[!#$%&'*+.^_\x60|~0-9A-Za-z-]+$`)

// NewServiceStore validates configuration but performs no database writes.
func NewServiceStore(db *gorm.DB, config ServiceStoreConfig) (*ServiceStore, error) {
	if db == nil {
		return nil, errors.New("auth: service store requires a GORM database")
	}
	if !config.EmailVerificationMode.valid() {
		return nil, ErrVerificationModeUnset
	}
	if err := configureBrowserSessionConfig(&config); err != nil {
		return nil, err
	}
	return &ServiceStore{db: db, config: config}, nil
}

func configureBrowserSessionConfig(config *ServiceStoreConfig) error {
	if config == nil {
		return errors.New("auth: browser session configuration is required")
	}
	if config.SessionAbsoluteLife <= 0 || config.SessionIdleLife <= 0 || config.SessionIdleLife > config.SessionAbsoluteLife {
		return errors.New("auth: browser session absolute and idle lifetimes must be positive, with idle no longer than absolute")
	}
	if config.SessionCookieName == "" {
		config.SessionCookieName = "__Host-nexss_session"
	}
	if !cookieNamePattern.MatchString(config.SessionCookieName) {
		return errors.New("auth: unsafe browser session cookie name")
	}
	if config.AllowInsecureCookies && (strings.HasPrefix(config.SessionCookieName, "__Host-") || strings.HasPrefix(config.SessionCookieName, "__Secure-")) {
		return errors.New("auth: prefixed browser session cookies must remain Secure")
	}
	config.SessionCookieSecure = !config.AllowInsecureCookies
	if config.Now == nil {
		config.Now = time.Now
	}
	return nil
}

// Migrate explicitly creates the service-store tables and indexes.
func (store *ServiceStore) Migrate(ctx context.Context) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	return MigrateServiceStore(ctx, store.db)
}

// CheckSchema verifies that explicit service-store migrations have been applied.
// It does not create or modify tables.
func (store *ServiceStore) CheckSchema(ctx context.Context) error {
	if store == nil || store.db == nil {
		return errors.New("auth: service store requires a GORM database")
	}
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	migrator := store.db.WithContext(ctx).Migrator()
	for _, table := range []string{
		"auth_service_accounts", "auth_service_sessions", "auth_service_one_time_tokens", "auth_service_email_mfa_challenges", "auth_service_second_factor_settings",
	} {
		if !migrator.HasTable(table) {
			return fmt.Errorf("auth: service-store table %q is missing; run the explicit auth migration", table)
		}
	}
	return nil
}

// MigrateServiceStore creates the service-store tables and indexes explicitly.
// Hosts call it from a privileged migration workflow, not during request handling.
func MigrateServiceStore(ctx context.Context, db *gorm.DB) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if db == nil {
		return errors.New("auth: service-store migration requires a GORM database")
	}
	return db.WithContext(ctx).AutoMigrate(
		&serviceStoreAccount{}, &serviceStoreSession{}, &serviceStoreOneTimeToken{}, &serviceStoreEmailMFAChallenge{}, &serviceStoreSecondFactorSetting{},
	)
}

func (store *ServiceStore) EmailVerificationMode(ctx context.Context) (EmailVerificationMode, error) {
	if err := serviceStoreContextError(ctx); err != nil {
		return "", err
	}
	return store.config.EmailVerificationMode, nil
}

func (store *ServiceStore) FindByIdentifier(ctx context.Context, identifier string) (Account, error) {
	if email := normalizeEmail(identifier); email != "" {
		return store.FindByEmail(ctx, email)
	}
	username := strings.ToLower(strings.TrimSpace(identifier))
	if username == "" || !validUsername(username) {
		return Account{}, ErrAccountNotFound
	}
	var row serviceStoreAccount
	if err := store.query(ctx).Where("username = ?", username).Take(&row).Error; err != nil {
		return Account{}, serviceStoreReadError(err)
	}
	return accountFromServiceStore(row), nil
}

func (store *ServiceStore) FindByEmail(ctx context.Context, email string) (Account, error) {
	email = normalizeEmail(email)
	if email == "" {
		return Account{}, ErrAccountNotFound
	}
	var row serviceStoreAccount
	if err := store.query(ctx).Where("email = ?", email).Take(&row).Error; err != nil {
		return Account{}, serviceStoreReadError(err)
	}
	return accountFromServiceStore(row), nil
}

func (store *ServiceStore) FindByID(ctx context.Context, id string) (Account, error) {
	if id == "" {
		return Account{}, ErrAccountNotFound
	}
	var row serviceStoreAccount
	if err := store.query(ctx).Where("id = ?", id).Take(&row).Error; err != nil {
		return Account{}, serviceStoreReadError(err)
	}
	return accountFromServiceStore(row), nil
}

// ListAccountsAfter implements keyset pagination without COUNT or OFFSET. It
// fetches one extra row to determine whether a next cursor is necessary.
func (store *ServiceStore) ListAccountsAfter(ctx context.Context, afterID string, limit int) ([]AccountSummary, bool, error) {
	if err := serviceStoreContextError(ctx); err != nil {
		return nil, false, err
	}
	if store == nil || limit <= 0 || limit > AccountListMaxLimit || (afterID != "" && !validAccountCursorID(afterID)) {
		return nil, false, ErrInvalidInput
	}
	query := store.query(ctx).Model(&serviceStoreAccount{}).
		Select("id", "email", "username", "email_verified").
		Order("id ASC").Limit(limit + 1)
	if afterID != "" {
		query = query.Where("id > ?", afterID)
	}
	var rows []serviceStoreAccountSummary
	if err := query.Find(&rows).Error; err != nil {
		return nil, false, fmt.Errorf("auth: list account page: %w", err)
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	return accountSummaries(rows), hasMore, nil
}

func accountSummaries(rows []serviceStoreAccountSummary) []AccountSummary {
	summaries := make([]AccountSummary, len(rows))
	for i, row := range rows {
		summaries[i] = AccountSummary(row)
	}
	return summaries
}

// CreatePasswordAccount is the host-policy implementation. The database unique
// constraints arbitrate concurrent registrations, while the transaction keeps
// eligibility checks and account creation in one atomic operation.
func (store *ServiceStore) CreatePasswordAccount(ctx context.Context, attempt RegistrationAttempt, input NewPasswordAccount) (Account, error) {
	if err := serviceStoreContextError(ctx); err != nil {
		return Account{}, err
	}
	if !store.config.RegistrationEnabled {
		return Account{}, ErrInvalidInput
	}
	if store.config.RejectUnconfiguredInviteCodes && strings.TrimSpace(attempt.InviteCode) != "" {
		return Account{}, ErrInvalidInput
	}
	email := normalizeEmail(input.Email)
	if email == "" || !validUsername(input.Username) || input.PasswordHash == "" {
		return Account{}, ErrInvalidInput
	}
	if store.config.TermsRequired && !attempt.TermsAccepted {
		return Account{}, ErrInvalidInput
	}
	if input.EmailVerified && store.config.EmailVerificationMode != VerificationDisabled {
		return Account{}, ErrInvalidInput
	}
	username := strings.ToLower(strings.TrimSpace(input.Username))
	row := serviceStoreAccount{
		ID: uuid.NewString(), Email: email, Username: username,
		PasswordHash: input.PasswordHash, EmailVerified: input.EmailVerified,
	}
	err := store.transaction(ctx, func(tx *gorm.DB, _ context.Context) error {
		return tx.Create(&row).Error
	})
	if isServiceStoreUniqueViolation(err) {
		return Account{}, &AccountAlreadyExistsError{Field: "email or username"}
	}
	if err != nil {
		return Account{}, fmt.Errorf("auth: create account: %w", err)
	}
	return accountFromServiceStore(row), nil
}

// ProvisionProviderAccount is disabled until a provider implementation is
// deliberately supplied; this adapter never implies OAuth availability.
func (*ServiceStore) ProvisionProviderAccount(context.Context, ProviderIdentity, RegistrationAttempt) (Account, error) {
	return Account{}, ErrOAuthUnavailable
}

func (*ServiceStore) FindByProviderIdentity(context.Context, string, string) (Account, error) {
	return Account{}, ErrOAuthUnavailable
}

func (*ServiceStore) LinkProviderIdentity(context.Context, string, string, string, string) error {
	return ErrOAuthUnavailable
}

func (*ServiceStore) LinkProviderIdentityForSession(context.Context, string, string, uint64, string, string, string) error {
	return ErrOAuthUnavailable
}

// UpdatePasswordAndRevokeAuth changes the password version and removes all
// browser sessions and outstanding reset/verification tokens atomically.
func (store *ServiceStore) UpdatePasswordAndRevokeAuth(ctx context.Context, subject, passwordHash string) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if subject == "" || passwordHash == "" {
		return ErrInvalidInput
	}
	return store.transaction(ctx, func(tx *gorm.DB, _ context.Context) error {
		result := tx.Model(&serviceStoreAccount{}).Where("id = ?", subject).Updates(map[string]any{
			"password_hash": passwordHash,
			"auth_version":  gorm.Expr("auth_version + 1"),
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrAccountNotFound
		}
		if err := tx.Where("subject = ?", subject).Delete(&serviceStoreSession{}).Error; err != nil {
			return err
		}
		if err := tx.Where("subject = ? AND purpose IN ?", subject, []string{passwordResetPurpose, emailVerificationPurpose}).Delete(&serviceStoreOneTimeToken{}).Error; err != nil {
			return err
		}
		return tx.Where("subject = ?", subject).Delete(&serviceStoreEmailMFAChallenge{}).Error
	})
}

func (store *ServiceStore) MarkEmailVerified(ctx context.Context, subject string) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if subject == "" {
		return ErrAccountNotFound
	}
	result := store.query(ctx).Model(&serviceStoreAccount{}).Where("id = ?", subject).Update("email_verified", true)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrAccountNotFound
	}
	return nil
}

// PasswordResetTokens returns a store scoped to password-reset purpose.
func (store *ServiceStore) PasswordResetTokens() OneTimeTokens {
	return OneTimeTokens{Store: serviceStoreTokenStore{owner: store, purpose: passwordResetPurpose}}
}

// EmailVerificationTokens returns a store scoped to email-verification purpose.
func (store *ServiceStore) EmailVerificationTokens() OneTimeTokens {
	return OneTimeTokens{Store: serviceStoreTokenStore{owner: store, purpose: emailVerificationPurpose}}
}

// EmailMFAChallenges returns the durable challenge store used by the email
// second-factor provider.
func (store *ServiceStore) EmailMFAChallenges() EmailMFAChallengeStore { return store }

func (store *ServiceStore) SecondFactorEnabled(ctx context.Context, subject, providerID string) (bool, error) {
	if err := serviceStoreContextError(ctx); err != nil {
		return false, err
	}
	if store == nil || subject == "" || !validSecondFactorProviderID(providerID) {
		return false, ErrInvalidInput
	}
	var setting serviceStoreSecondFactorSetting
	if err := store.query(ctx).Where("subject = ? AND provider = ?", subject, providerID).Take(&setting).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("auth: read second-factor setting: %w", err)
	}
	return setting.Enabled, nil
}

func (store *ServiceStore) SetSecondFactorEnabled(ctx context.Context, subject, providerID string, enabled bool) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if store == nil || subject == "" || !validSecondFactorProviderID(providerID) {
		return ErrInvalidInput
	}
	return store.transaction(ctx, func(tx *gorm.DB, _ context.Context) error {
		var account serviceStoreAccount
		if err := tx.Where("id = ?", subject).Take(&account).Error; err != nil {
			return serviceStoreReadError(err)
		}
		if enabled && providerID == emailField && !account.EmailVerified {
			return ErrEmailNotVerified
		}
		setting := serviceStoreSecondFactorSetting{Subject: subject, Provider: providerID, Enabled: enabled}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "subject"}, {Name: "provider"}},
			DoUpdates: clause.AssignmentColumns([]string{"enabled"}),
		}).Create(&setting).Error; err != nil {
			return err
		}
		if !enabled && providerID == emailField {
			return tx.Where("subject = ?", subject).Delete(&serviceStoreEmailMFAChallenge{}).Error
		}
		return nil
	})
}

func validSecondFactorProviderID(providerID string) bool {
	return providerID != "" && len(providerID) <= 32 && strings.TrimSpace(providerID) == providerID
}

func (store *ServiceStore) EstablishBrowserSession(ctx context.Context, session BrowserSession) error {
	exchange, ok := HTTPExchangeFromContext(ctx)
	if !ok {
		return errors.New("auth: browser session requires an active HTTP exchange")
	}
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if session.Subject == "" || session.ExpiresAt.IsZero() {
		return ErrInvalidInput
	}
	now := store.config.Now()
	started := session.StartedAt
	if started.IsZero() {
		started = now
	}
	if started.After(now) || !session.ExpiresAt.After(now) {
		return ErrInvalidInput
	}
	absoluteExpiry := started.Add(store.config.SessionAbsoluteLife)
	expires := session.ExpiresAt
	if absoluteExpiry.Before(expires) {
		expires = absoluteExpiry
	}
	if !expires.After(now) {
		return ErrInvalidInput
	}
	opaque, err := NewOpaqueToken()
	if err != nil {
		return err
	}
	digest := TokenDigest(opaque.Value)
	if len(digest) != sha256.Size*2 {
		return errors.New("auth: invalid generated browser session digest")
	}
	cookieExpiry := expires
	row := serviceStoreSession{
		Digest: digest, Subject: session.Subject, AuthVersion: session.AuthVersion,
		StartedAt: started, ExpiresAt: expires, LastSeenAt: now,
	}
	err = store.transaction(ctx, func(tx *gorm.DB, _ context.Context) error {
		if oldCookie, cookieErr := exchange.Request.Cookie(store.config.SessionCookieName); cookieErr == nil && oldCookie.Value != "" {
			if deleteErr := tx.Where("digest = ?", TokenDigest(oldCookie.Value)).Delete(&serviceStoreSession{}).Error; deleteErr != nil {
				return deleteErr
			}
		}
		return tx.Create(&row).Error
	})
	if err != nil {
		return fmt.Errorf("auth: establish browser session: %w", err)
	}
	http.SetCookie(exchange.Response, store.sessionCookie(opaque.Value, cookieExpiry, now))
	return nil
}

func (store *ServiceStore) CurrentBrowserSession(ctx context.Context) (BrowserSession, bool, error) {
	exchange, ok := HTTPExchangeFromContext(ctx)
	if !ok {
		return BrowserSession{}, false, errors.New("auth: browser session requires an active HTTP exchange")
	}
	if err := serviceStoreContextError(ctx); err != nil {
		return BrowserSession{}, false, err
	}
	cookie, cookieFound := serviceStoreRequestCookie(exchange.Request, store.config.SessionCookieName)
	if !cookieFound || cookie.Value == "" {
		return BrowserSession{}, false, nil
	}
	digest := TokenDigest(cookie.Value)
	now := store.config.Now()
	var row serviceStoreSession
	if sessionErr := store.query(ctx).Where("digest = ?", digest).Take(&row).Error; sessionErr != nil {
		if errors.Is(sessionErr, gorm.ErrRecordNotFound) {
			return BrowserSession{}, false, nil
		}
		return BrowserSession{}, false, sessionErr
	}
	if !row.ExpiresAt.After(now) || !row.LastSeenAt.Add(store.config.SessionIdleLife).After(now) {
		if deleteErr := store.query(ctx).Where("digest = ?", digest).Delete(&serviceStoreSession{}).Error; deleteErr != nil {
			return BrowserSession{}, false, deleteErr
		}
		store.clearSessionCookie(exchange.Response)
		return BrowserSession{}, false, nil
	}
	account, accountErr := store.FindByID(ctx, row.Subject)
	if accountErr != nil {
		if errors.Is(accountErr, ErrAccountNotFound) {
			store.clearSessionCookie(exchange.Response)
			return BrowserSession{}, false, nil
		}
		return BrowserSession{}, false, accountErr
	}
	if account.AuthVersion != row.AuthVersion {
		if deleteErr := store.query(ctx).Where("digest = ?", digest).Delete(&serviceStoreSession{}).Error; deleteErr != nil {
			return BrowserSession{}, false, deleteErr
		}
		store.clearSessionCookie(exchange.Response)
		return BrowserSession{}, false, nil
	}
	updated := store.query(ctx).Model(&serviceStoreSession{}).
		Where("digest = ? AND subject = ? AND auth_version = ? AND expires_at > ? AND last_seen_at > ?", digest, row.Subject, row.AuthVersion, now, now.Add(-store.config.SessionIdleLife)).
		Update("last_seen_at", now)
	if updated.Error != nil {
		return BrowserSession{}, false, updated.Error
	}
	if updated.RowsAffected != 1 {
		store.clearSessionCookie(exchange.Response)
		return BrowserSession{}, false, nil
	}
	return BrowserSession{
		Subject: row.Subject, AuthVersion: row.AuthVersion,
		StartedAt: row.StartedAt, ExpiresAt: row.ExpiresAt,
	}, true, nil
}

func serviceStoreRequestCookie(request *http.Request, name string) (*http.Cookie, bool) {
	if request == nil || name == "" {
		return nil, false
	}
	for _, cookie := range request.Cookies() {
		if cookie.Name == name {
			return cookie, true
		}
	}
	return nil, false
}

func (store *ServiceStore) EndBrowserSession(ctx context.Context) error {
	exchange, ok := HTTPExchangeFromContext(ctx)
	if !ok {
		return errors.New("auth: browser session requires an active HTTP exchange")
	}
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if cookie, err := exchange.Request.Cookie(store.config.SessionCookieName); err == nil && cookie.Value != "" {
		if err := store.query(ctx).Where("digest = ?", TokenDigest(cookie.Value)).Delete(&serviceStoreSession{}).Error; err != nil {
			return err
		}
	}
	store.clearSessionCookie(exchange.Response)
	return nil
}

func (store *ServiceStore) sessionCookie(value string, expires, now time.Time) *http.Cookie {
	return newBrowserSessionCookie(store.config.SessionCookieName, store.config.SessionCookieSecure, value, expires, now)
}

func (store *ServiceStore) clearSessionCookie(response http.ResponseWriter) {
	clearBrowserSessionCookie(response, store.config.SessionCookieName, store.config.SessionCookieSecure)
}

func newBrowserSessionCookie(name string, secure bool, value string, expires, now time.Time) *http.Cookie {
	maxAge := max(int(expires.Sub(now)/time.Second), 1)
	//nolint:gosec // The shared constructor enforces Secure unless insecure cookies are explicitly enabled for development/test.
	return &http.Cookie{
		Name: name, Value: value, Path: "/",
		Expires: expires, MaxAge: maxAge, HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteLaxMode,
	}
}

func clearBrowserSessionCookie(response http.ResponseWriter, name string, secure bool) {
	//nolint:gosec // The deletion cookie follows the same constructor-enforced Secure policy as newBrowserSessionCookie.
	http.SetCookie(response, &http.Cookie{
		Name: name, Value: "", Path: "/",
		Expires: time.Unix(1, 0), MaxAge: -1, HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}

type serviceStoreTokenStore struct {
	owner   *ServiceStore
	purpose string
}

func (tokens serviceStoreTokenStore) InsertOneTimeToken(ctx context.Context, digest, subject string, expiresAt time.Time) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if tokens.owner == nil || subject == "" || len(digest) != sha256.Size*2 || !isLowerHex(digest) || expiresAt.IsZero() {
		return ErrInvalidInput
	}
	return tokens.owner.transaction(ctx, func(tx *gorm.DB, _ context.Context) error {
		if err := tx.Where("subject = ? AND purpose = ?", subject, tokens.purpose).Delete(&serviceStoreOneTimeToken{}).Error; err != nil {
			return err
		}
		return tx.Create(&serviceStoreOneTimeToken{Digest: digest, Purpose: tokens.purpose, Subject: subject, ExpiresAt: expiresAt}).Error
	})
}

func (tokens serviceStoreTokenStore) ConsumeOneTimeToken(ctx context.Context, digest string, now time.Time, apply func(context.Context, string) error) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if tokens.owner == nil || len(digest) != sha256.Size*2 || !isLowerHex(digest) || now.IsZero() || apply == nil {
		return ErrInvalidOneTimeToken
	}
	return tokens.owner.transaction(ctx, func(tx *gorm.DB, txctx context.Context) error {
		var row serviceStoreOneTimeToken
		if err := tx.Where("digest = ? AND purpose = ? AND expires_at > ?", digest, tokens.purpose, now).Take(&row).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrInvalidOneTimeToken
			}
			return err
		}
		deleted := tx.Where("digest = ? AND purpose = ? AND expires_at > ?", digest, tokens.purpose, now).Delete(&serviceStoreOneTimeToken{})
		if deleted.Error != nil {
			return deleted.Error
		}
		if deleted.RowsAffected != 1 {
			return ErrInvalidOneTimeToken
		}
		return apply(txctx, row.Subject)
	})
}

func (tokens serviceStoreTokenStore) RevokeOneTimeToken(ctx context.Context, digest string) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if tokens.owner == nil || len(digest) != sha256.Size*2 || !isLowerHex(digest) {
		return ErrInvalidInput
	}
	return tokens.owner.query(ctx).Where("digest = ? AND purpose = ?", digest, tokens.purpose).Delete(&serviceStoreOneTimeToken{}).Error
}

func (store *ServiceStore) CreateEmailMFAChallenge(ctx context.Context, digest, subject string, authVersion uint64, verifier string, expiresAt time.Time) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if store == nil || subject == "" || len(digest) != sha256.Size*2 || !isLowerHex(digest) || len(verifier) != 43 || expiresAt.IsZero() {
		return ErrInvalidInput
	}
	return store.transaction(ctx, func(tx *gorm.DB, _ context.Context) error {
		if err := tx.Where("subject = ?", subject).Delete(&serviceStoreEmailMFAChallenge{}).Error; err != nil {
			return err
		}
		return tx.Create(&serviceStoreEmailMFAChallenge{
			Digest: digest, Subject: subject, AuthVersion: authVersion,
			Verifier: verifier, ExpiresAt: expiresAt,
		}).Error
	})
}

func (store *ServiceStore) ConsumeEmailMFAChallenge(ctx context.Context, digest, verifier string, now time.Time, maxAttempts int) (subject string, authVersion uint64, consumeErr error) {
	if err := serviceStoreContextError(ctx); err != nil {
		return "", 0, err
	}
	if store == nil || len(digest) != sha256.Size*2 || !isLowerHex(digest) || len(verifier) != 43 || now.IsZero() || maxAttempts < 1 {
		return "", 0, ErrInvalidSecondFactor
	}
	var invalid error
	consumeErr = store.transaction(ctx, func(tx *gorm.DB, _ context.Context) error {
		var row serviceStoreEmailMFAChallenge
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("digest = ? AND expires_at > ?", digest, now).Take(&row).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				invalid = ErrInvalidSecondFactor
				return nil
			}
			return err
		}
		if row.Attempts >= maxAttempts || subtle.ConstantTimeCompare([]byte(row.Verifier), []byte(verifier)) != 1 {
			invalid = ErrInvalidSecondFactor
			if row.Attempts+1 >= maxAttempts {
				return tx.Delete(&row).Error
			}
			return tx.Model(&row).Update("attempts", row.Attempts+1).Error
		}
		deleted := tx.Where("digest = ? AND expires_at > ?", digest, now).Delete(&serviceStoreEmailMFAChallenge{})
		if deleted.Error != nil {
			return deleted.Error
		}
		if deleted.RowsAffected != 1 {
			invalid = ErrInvalidSecondFactor
			return nil
		}
		subject, authVersion = row.Subject, row.AuthVersion
		return nil
	})
	if consumeErr != nil {
		return "", 0, consumeErr
	}
	if invalid != nil {
		return "", 0, invalid
	}
	return subject, authVersion, nil
}

func (store *ServiceStore) RevokeEmailMFAChallenge(ctx context.Context, digest string) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if store == nil || len(digest) != sha256.Size*2 || !isLowerHex(digest) {
		return ErrInvalidInput
	}
	return store.query(ctx).Where("digest = ?", digest).Delete(&serviceStoreEmailMFAChallenge{}).Error
}

func (store *ServiceStore) query(ctx context.Context) *gorm.DB {
	if ctx != nil {
		if tx, ok := ctx.Value(serviceStoreContextKey{}).(*gorm.DB); ok && tx != nil {
			return tx.WithContext(ctx)
		}
		return store.db.WithContext(ctx)
	}
	return store.db
}

func (store *ServiceStore) transaction(ctx context.Context, apply func(*gorm.DB, context.Context) error) error {
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if tx, ok := ctx.Value(serviceStoreContextKey{}).(*gorm.DB); ok && tx != nil {
		return apply(tx.WithContext(ctx), ctx)
	}
	return store.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		txctx := context.WithValue(ctx, serviceStoreContextKey{}, tx)
		return apply(tx, txctx)
	})
}

func serviceStoreContextError(ctx context.Context) error {
	if ctx == nil {
		return errors.New("auth: nil context")
	}
	return ctx.Err()
}

func serviceStoreReadError(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrAccountNotFound
	}
	return err
}

func accountFromServiceStore(row serviceStoreAccount) Account {
	return Account(row)
}

func isServiceStoreUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	sqliteErr, ok := errors.AsType[sqlite3.Error](err)
	if ok {
		return sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique || sqliteErr.ExtendedCode == sqlite3.ErrConstraintPrimaryKey
	}
	var sqlState interface{ SQLState() string }
	return errors.As(err, &sqlState) && sqlState.SQLState() == "23505"
}

var (
	_ AccountStore                        = (*ServiceStore)(nil)
	_ AccountCursorLister                 = (*ServiceStore)(nil)
	_ HostPolicy                          = (*ServiceStore)(nil)
	_ BrowserSessionHost                  = (*ServiceStore)(nil)
	_ AuthenticatedProviderIdentityLinker = (*ServiceStore)(nil)
	_ OneTimeTokenStore                   = serviceStoreTokenStore{}
	_ OneTimeTokenRevoker                 = serviceStoreTokenStore{}
	_ EmailMFAChallengeStore              = (*ServiceStore)(nil)
)
