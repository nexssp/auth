package nexssflow

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/compiler/contracts"
	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xerr"
	redis "github.com/redis/go-redis/v9"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/nexssp/auth"
	"github.com/nexssp/auth/security/ratelimit"
)

type hostRuntimeScopeKey struct{}

const hostRuntimeReadinessTimeout = time.Second

type hostRuntimeScope struct {
	mu      sync.RWMutex
	runtime *authHostRuntime
}

// WithHostRuntimeScope gives one runner invocation an explicit home for its
// host-owned Auth runtime. The returned context must also be passed to the Flow
// runner so its RunScope can close the runtime on every exit path.
func WithHostRuntimeScope(ctx context.Context) (context.Context, error) {
	if ctx == nil {
		return nil, errors.New("auth runtime: invocation context is required")
	}
	if _, err := hostRuntimeScopeFromContext(ctx); err == nil {
		return ctx, nil
	}
	return context.WithValue(ctx, hostRuntimeScopeKey{}, &hostRuntimeScope{}), nil
}

func hostRuntimeScopeFromContext(ctx context.Context) (*hostRuntimeScope, error) {
	if ctx == nil {
		return nil, errors.New("auth runtime: invocation context is required")
	}
	if scope, ok := ctx.Value(hostRuntimeScopeKey{}).(*hostRuntimeScope); ok && scope != nil {
		return scope, nil
	}
	if registry, ok := contracts.ServiceRegistryFromContext(ctx); ok {
		scope, err := serviceFromRegistry[*hostRuntimeScope](registry, ServiceSlotHostRuntimeScope)
		if err == nil && scope != nil {
			return scope, nil
		}
	}
	return nil, errors.New("auth runtime: invocation provider scope is unavailable; use the Auth Flow bundle")
}

func (scope *hostRuntimeScope) current() *authHostRuntime {
	if scope == nil {
		return nil
	}
	scope.mu.RLock()
	defer scope.mu.RUnlock()
	return scope.runtime
}

func (scope *hostRuntimeScope) install(runtime *authHostRuntime) bool {
	if scope == nil || runtime == nil {
		return false
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if scope.runtime != nil && !scope.runtime.isClosed() {
		return false
	}
	scope.runtime = runtime
	return true
}

func (scope *hostRuntimeScope) clear(runtime *authHostRuntime) {
	if scope == nil {
		return
	}
	scope.mu.Lock()
	if scope.runtime == runtime {
		scope.runtime = nil
	}
	scope.mu.Unlock()
}

func (scope *hostRuntimeScope) take() *authHostRuntime {
	if scope == nil {
		return nil
	}
	scope.mu.Lock()
	runtime := scope.runtime
	scope.runtime = nil
	scope.mu.Unlock()
	return runtime
}

func (scope *hostRuntimeScope) close() error {
	runtime := scope.take()
	if runtime == nil {
		return nil
	}
	return runtime.close()
}

type hostRuntimeConfig struct {
	databaseURL          string
	redisURL             string
	publicOrigin         string
	turnstileEnabled     bool
	turnstileSecret      string
	turnstileHostname    string
	mfaPepper            []byte
	emailVerification    auth.EmailVerificationMode
	registrationEnabled  bool
	termsRequired        bool
	sessionCookieName    string
	csrfCookieName       string
	allowInsecureCookies bool
	developmentOnly      bool
	sessionAbsoluteLife  time.Duration
	sessionIdleLife      time.Duration
	smtpHost             string
	smtpPort             int
	smtpUsername         string
	smtpPassword         string
	smtpFrom             string
	smtpTLSMode          string
	rateLimitRPS         float64
	rateLimitBurst       int
	targetLimitRPS       float64
	targetLimitBurst     int
	rateLimitHMACKey     []byte
	trustedProxyCIDRs    []netip.Prefix
}

type authHostRuntime struct {
	config          hostRuntimeConfig
	store           *auth.ServiceStore
	service         *auth.Service
	baseBoundary    *hostRequestBoundary
	requestBoundary *auth.RateLimitedRequestBoundary
	actionBoundary  ActionBoundary
	targetLimiter   ratelimit.Limiter
	db              *gorm.DB
	sqlDB           *sql.DB
	redisClient     *redis.Client
	mu              sync.RWMutex
	closed          bool
}

func hostRuntimeActions() []action.AnyAction {
	return []action.AnyAction{
		action.New("auth.runtime.migrate", func(ctx context.Context, _ struct{}) (struct{}, error) {
			return struct{}{}, migrateServiceStoreFromEnvironment(ctx)
		}).Description("Apply the explicit PostgreSQL migrations for the Auth service store").Internal().Build(),
		action.New("auth.runtime.initialize", func(ctx context.Context, _ struct{}) (struct{}, error) {
			return struct{}{}, initializeHostRuntime(ctx)
		}).Description("Validate and initialize the host-configured Auth runtime before starting the HTTP listener").Internal().Build(),
		action.New("auth.runtime.readiness", func(ctx context.Context, _ struct{}) (struct{}, error) {
			scope, err := hostRuntimeScopeFromContext(ctx)
			if err != nil {
				return struct{}{}, xerr.Unavailable("Authentication runtime is unavailable")
			}
			runtime := scope.current()
			if runtime == nil || !runtime.ready() {
				return struct{}{}, xerr.Unavailable("Authentication runtime is unavailable")
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return struct{}{}, hostRuntimeReadinessContextError(ctxErr)
			}
			probeCtx, cancel := context.WithTimeout(ctx, hostRuntimeReadinessTimeout)
			defer cancel()
			if pingErr := runtime.sqlDB.PingContext(probeCtx); pingErr != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return struct{}{}, hostRuntimeReadinessContextError(ctxErr)
				}
				return struct{}{}, xerr.Unavailable("Authentication PostgreSQL is unavailable", pingErr)
			}
			if redisErr := runtime.redisClient.Ping(probeCtx).Err(); redisErr != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return struct{}{}, hostRuntimeReadinessContextError(ctxErr)
				}
				return struct{}{}, xerr.Unavailable("Authentication Redis is unavailable", redisErr)
			}
			return struct{}{}, nil
		}).Description("Check Auth PostgreSQL and Redis with bounded non-mutating pings").Internal().Build(),
		action.New("auth.runtime.shutdown", func(ctx context.Context, _ struct{}) (struct{}, error) {
			return struct{}{}, shutdownHostRuntime(ctx)
		}).Description("Close the Auth runtime's PostgreSQL and Redis connections after the HTTP listener stops").Internal().Build(),
	}
}

func hostRuntimeReadinessContextError(ctxErr error) error {
	switch {
	case errors.Is(ctxErr, context.Canceled):
		return xerr.Canceled("Authentication runtime readiness check was canceled", ctxErr)
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return xerr.Timeout("Authentication runtime readiness check timed out", ctxErr)
	default:
		return xerr.Unavailable("Authentication runtime readiness check failed", ctxErr)
	}
}

func newAuthHTTPMiddleware(ctx context.Context) (func(http.Handler) http.Handler, error) {
	scope, err := hostRuntimeScopeFromContext(ctx)
	if err != nil {
		return nil, err
	}
	runtime := scope.current()
	if runtime == nil {
		return nil, errors.New("auth runtime is not initialized; call auth.runtime.initialize() before thttp.listen")
	}
	if runtime.isClosed() {
		return nil, errors.New("auth runtime has already been shut down")
	}
	if !runtime.ready() {
		return nil, errors.New("auth runtime is not ready; call auth.runtime.initialize() before thttp.listen")
	}
	return runtime.middleware, nil
}

func initializeHostRuntime(ctx context.Context) error {
	if ctx == nil {
		return errors.New("auth runtime: request context is required")
	}
	scope, err := hostRuntimeScopeFromContext(ctx)
	if err != nil {
		return err
	}
	current := scope.current()
	if current != nil && !current.isClosed() {
		return errors.New("auth runtime is already initialized for this invocation")
	}
	if _, ok := compiler.RunScopeFromContext(ctx); !ok {
		return errors.New("auth runtime: initialization requires a Flow invocation scope for cleanup")
	}

	config, err := hostRuntimeConfigFromEnvironment()
	if err != nil {
		return err
	}
	runtime, err := buildHostRuntime(ctx, config)
	if err != nil {
		return err
	}
	return installHostRuntime(ctx, scope, runtime)
}

func installHostRuntime(ctx context.Context, scope *hostRuntimeScope, runtime *authHostRuntime) error {
	if runtime == nil {
		return errors.New("auth runtime: cannot install a nil runtime")
	}
	closeOnError := func(err error) error {
		_ = runtime.close()
		return err
	}
	if scope == nil {
		return closeOnError(errors.New("auth runtime: invocation scope is required"))
	}
	if _, ok := compiler.RunScopeFromContext(ctx); !ok {
		return closeOnError(errors.New("auth runtime: initialization requires a Flow invocation scope for cleanup"))
	}
	if !scope.install(runtime) {
		return closeOnError(errors.New("auth runtime is already initialized for this invocation"))
	}
	if err := registerHostRuntimeRunCleanup(ctx, runtime); err != nil {
		scope.clear(runtime)
		_ = runtime.close()
		return fmt.Errorf("auth runtime: register NFlow invocation cleanup: %w", err)
	}
	return nil
}

func registerHostRuntimeRunCleanup(ctx context.Context, runtime *authHostRuntime) error {
	flowScope, ok := compiler.RunScopeFromContext(ctx)
	if !ok {
		return errors.New("auth runtime: Flow invocation scope is required for cleanup")
	}
	hostScope, err := hostRuntimeScopeFromContext(ctx)
	if err != nil {
		return err
	}
	_, err = flowScope.Register(func(context.Context) error {
		hostScope.clear(runtime)
		return runtime.close()
	})
	if err != nil {
		return err
	}
	if runtime.isClosed() {
		return errors.New("NFlow invocation ended during initialization")
	}
	return nil
}

func shutdownHostRuntime(ctx context.Context) error {
	scope, err := hostRuntimeScopeFromContext(ctx)
	if err != nil {
		return err
	}
	runtime := scope.take()
	if runtime == nil {
		return nil
	}
	return runtime.close()
}

func buildHostRuntime(ctx context.Context, config hostRuntimeConfig) (*authHostRuntime, error) {
	db, sqlDB, err := openPostgres(ctx, config.databaseURL)
	if err != nil {
		return nil, fmt.Errorf("auth runtime: connect to PostgreSQL: %w", err)
	}
	closeDatabase := true
	defer func() {
		if closeDatabase {
			_ = sqlDB.Close()
		}
	}()

	storeConfig := auth.ServiceStoreConfig{
		EmailVerificationMode:         config.emailVerification,
		RegistrationEnabled:           config.registrationEnabled,
		TermsRequired:                 config.termsRequired,
		RejectUnconfiguredInviteCodes: true,
		SessionCookieName:             config.sessionCookieName,
		AllowInsecureCookies:          config.allowInsecureCookies,
		SessionAbsoluteLife:           config.sessionAbsoluteLife,
		SessionIdleLife:               config.sessionIdleLife,
	}
	store, err := auth.NewServiceStore(db, storeConfig)
	if err != nil {
		return nil, fmt.Errorf("auth runtime: configure service store: %w", err)
	}
	if schemaErr := store.CheckSchema(ctx); schemaErr != nil {
		return nil, schemaErr
	}

	redisOptions, err := redis.ParseURL(config.redisURL)
	if err != nil {
		return nil, errors.New("auth runtime: AUTH_REDIS_URL is invalid; use a rediss:// URL")
	}
	redisURL, err := url.Parse(config.redisURL)
	if err != nil {
		return nil, errors.New("auth runtime: AUTH_REDIS_URL is invalid; use a rediss:// URL")
	}
	if redisURL.Scheme == "rediss" {
		if redisOptions.TLSConfig == nil || redisOptions.TLSConfig.InsecureSkipVerify {
			return nil, errors.New("auth runtime: Redis TLS certificate verification must remain enabled")
		}
		redisOptions.TLSConfig.MinVersion = tls.VersionTLS12
	}
	redisClient := redis.NewClient(redisOptions)
	if pingErr := redisClient.Ping(ctx).Err(); pingErr != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("auth runtime: connect to Redis session and rate-limit store: %w", pingErr)
	}
	browserSessions, err := auth.NewRedisBrowserSessionHost(redisClient, store, storeConfig)
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("auth runtime: configure Redis browser sessions: %w", err)
	}

	emails, err := newSMTPAuthEmailSender(smtpEmailConfig{
		Host: config.smtpHost, Port: config.smtpPort, Username: config.smtpUsername,
		Password: config.smtpPassword, From: config.smtpFrom, TLSMode: config.smtpTLSMode,
		BaseOrigin: config.publicOrigin, AllowInsecureLoopback: config.allowInsecureCookies,
	})
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("auth runtime: configure SMTP email delivery: %w", err)
	}
	secondFactor, err := auth.NewEmailCodeMFAProvider(store.EmailMFAChallenges(), emails, config.mfaPepper)
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("auth runtime: configure email MFA: %w", err)
	}

	service, err := auth.NewService(auth.ServiceConfig{
		Accounts: store, Policy: store, BrowserSessions: browserSessions,
		BrowserSessionLifetime: func(context.Context, auth.Account) (time.Duration, error) {
			return config.sessionAbsoluteLife, nil
		},
		Emails: emails, SecondFactor: secondFactor, SecondFactorSettings: store,
		PasswordResetTokens: store.PasswordResetTokens(), EmailVerifyTokens: store.EmailVerificationTokens(),
	})
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("auth runtime: construct Auth service: %w", err)
	}

	ipLimiter := ratelimit.NewRedisLimiter(redisClient, config.rateLimitRPS, config.rateLimitBurst, "nflow_backend_auth_ip")
	targetLimiter := ratelimit.NewRedisLimiter(redisClient, config.targetLimitRPS, config.targetLimitBurst, "nflow_backend_auth_target")
	baseBoundary := &hostRequestBoundary{origin: config.publicOrigin, csrfCookieName: config.csrfCookieName}
	requestBoundary, err := auth.NewRateLimitedRequestBoundary(baseBoundary, auth.RateLimitConfig{
		Default: ipLimiter,
		Key: func(_ context.Context, _ auth.BoundaryOperation, request *http.Request) (string, error) {
			ip, ipErr := trustedClientIP(request, config.trustedProxyCIDRs)
			if ipErr != nil {
				return "", ipErr
			}
			return keyedRateLimitIdentity(config.rateLimitHMACKey, ip.String()), nil
		},
	})
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("auth runtime: configure request rate limiting: %w", err)
	}
	flowBoundary, err := newHostRuntimeActionBoundary(&runtimeActionBoundary{requests: requestBoundary}, config)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}

	closeDatabase = false
	return &authHostRuntime{
		config: config, store: store, service: service, baseBoundary: baseBoundary,
		requestBoundary: requestBoundary, actionBoundary: flowBoundary, targetLimiter: targetLimiter, db: db,
		sqlDB: sqlDB, redisClient: redisClient,
	}, nil
}

func newHostRuntimeActionBoundary(next ActionBoundary, config hostRuntimeConfig) (ActionBoundary, error) {
	if !config.turnstileEnabled {
		return next, nil
	}
	verifier, err := auth.NewCloudflareTurnstileVerifier(auth.CloudflareTurnstileConfig{
		SecretKey: config.turnstileSecret, ExpectedHostname: config.turnstileHostname,
	})
	if err != nil {
		return nil, fmt.Errorf("auth runtime: configure Cloudflare Turnstile: %w", err)
	}
	boundary, err := NewTurnstileActionBoundary(next, verifier,
		auth.BoundaryLogin, auth.BoundaryMFAVerify, auth.BoundaryRegister, auth.BoundaryPasswordReset, auth.BoundaryEmailVerify)
	if err != nil {
		return nil, fmt.Errorf("auth runtime: configure Flow action boundary: %w", err)
	}
	return boundary, nil
}

func migrateServiceStoreFromEnvironment(ctx context.Context) error {
	if ctx == nil {
		return errors.New("auth migration: request context is required")
	}
	databaseURL, err := requiredEnvironment("DATABASE_URL")
	if err != nil {
		return err
	}
	allowInsecure, err := optionalBoolEnvironment("AUTH_ALLOW_INSECURE_COOKIES", false)
	if err != nil {
		return err
	}
	if validationErr := validateDatabaseURL(databaseURL, allowInsecure); validationErr != nil {
		return validationErr
	}
	db, sqlDB, err := openPostgres(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("auth migration: connect to PostgreSQL: %w", err)
	}
	defer sqlDB.Close()
	if err := auth.MigrateServiceStore(ctx, db); err != nil {
		return fmt.Errorf("auth migration: apply service-store migrations: %w", err)
	}
	return nil
}

func openPostgres(ctx context.Context, databaseURL string) (db *gorm.DB, sqlDB *sql.DB, err error) {
	db, err = gorm.Open(postgres.Open(databaseURL), &gorm.Config{TranslateError: true})
	if err != nil {
		return nil, nil, err
	}
	sqlDB, err = db.DB()
	if err != nil {
		return nil, nil, err
	}
	sqlDB.SetMaxOpenConns(20)
	sqlDB.SetMaxIdleConns(5)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, nil, err
	}
	return db, sqlDB, nil
}

func (runtime *authHostRuntime) close() error {
	if runtime == nil {
		return nil
	}
	runtime.mu.Lock()
	if runtime.closed {
		runtime.mu.Unlock()
		return nil
	}
	runtime.closed = true
	runtime.mu.Unlock()
	var closeErrors []error
	if runtime.redisClient != nil {
		if err := runtime.redisClient.Close(); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("close Redis client: %w", err))
		}
	}
	if runtime.sqlDB != nil {
		if err := runtime.sqlDB.Close(); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("close PostgreSQL pool: %w", err))
		}
	}
	return errors.Join(closeErrors...)
}

func (runtime *authHostRuntime) isClosed() bool {
	if runtime == nil {
		return true
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	return runtime.closed
}

func (runtime *authHostRuntime) ready() bool {
	return runtime != nil && !runtime.isClosed() && runtime.service != nil &&
		runtime.baseBoundary != nil && runtime.requestBoundary != nil &&
		runtime.actionBoundary != nil && runtime.targetLimiter != nil &&
		runtime.sqlDB != nil && runtime.redisClient != nil &&
		runtime.config.publicOrigin != "" && runtime.config.sessionCookieName != "" &&
		runtime.config.csrfCookieName != ""
}

func hostRuntimeConfigFromEnvironment() (hostRuntimeConfig, error) {
	var config hostRuntimeConfig
	loaders := []func(*hostRuntimeConfig) error{
		loadHostRuntimeDatabaseConfig,
		loadHostRuntimePolicyConfig,
		loadHostRuntimeSMTPConfig,
		loadHostRuntimeRateLimitConfig,
	}
	for _, load := range loaders {
		if err := load(&config); err != nil {
			return config, err
		}
	}
	if err := validateHostRuntimeConfig(config); err != nil {
		return config, err
	}
	return config, nil
}

func loadHostRuntimeDatabaseConfig(config *hostRuntimeConfig) error {
	var err error
	if config.databaseURL, err = requiredEnvironment("DATABASE_URL"); err != nil {
		return err
	}
	if config.redisURL, err = requiredEnvironment("AUTH_REDIS_URL"); err != nil {
		return err
	}
	if config.publicOrigin, err = requiredEnvironment("AUTH_PUBLIC_ORIGIN"); err != nil {
		return err
	}
	if config.publicOrigin, err = normalizePublicOrigin(config.publicOrigin); err != nil {
		return fmt.Errorf("auth runtime: %w", err)
	}
	return nil
}

func loadHostRuntimePolicyConfig(config *hostRuntimeConfig) error {
	var err error
	if turnstileErr := loadHostRuntimeTurnstileConfig(config); turnstileErr != nil {
		return turnstileErr
	}
	pepper, err := requiredSecretEnvironment("AUTH_MFA_PEPPER")
	if err != nil {
		return err
	}
	config.mfaPepper = []byte(pepper)
	mode, err := requiredEnvironment("AUTH_EMAIL_VERIFICATION_MODE")
	if err != nil {
		return err
	}
	config.emailVerification = auth.EmailVerificationMode(strings.TrimSpace(mode))
	if config.registrationEnabled, err = requiredBoolEnvironment("AUTH_REGISTRATION_ENABLED"); err != nil {
		return err
	}
	if config.termsRequired, err = requiredBoolEnvironment("AUTH_TERMS_REQUIRED"); err != nil {
		return err
	}
	if config.allowInsecureCookies, err = optionalBoolEnvironment("AUTH_ALLOW_INSECURE_COOKIES", false); err != nil {
		return err
	}
	config.sessionCookieName = optionalEnvironment("AUTH_SESSION_COOKIE_NAME")
	config.csrfCookieName = optionalEnvironment("AUTH_CSRF_COOKIE_NAME")
	if config.allowInsecureCookies {
		if config.sessionCookieName == "" {
			config.sessionCookieName = "nflow_session"
		}
		if config.csrfCookieName == "" {
			config.csrfCookieName = "nflow_csrf"
		}
	} else {
		if config.sessionCookieName == "" {
			config.sessionCookieName = "__Host-nexss_session"
		}
		if config.csrfCookieName == "" {
			config.csrfCookieName = "__Host-nflow_csrf"
		}
	}
	if config.sessionAbsoluteLife, err = optionalDurationEnvironment("AUTH_SESSION_ABSOLUTE_LIFETIME", 720*time.Hour); err != nil {
		return err
	}
	if config.sessionIdleLife, err = optionalDurationEnvironment("AUTH_SESSION_IDLE_LIFETIME", 12*time.Hour); err != nil {
		return err
	}
	return nil
}

func loadHostRuntimeTurnstileConfig(config *hostRuntimeConfig) error {
	enabled, err := optionalBoolEnvironment("AUTH_TURNSTILE_ENABLED", true)
	if err != nil {
		return err
	}
	config.turnstileEnabled = enabled
	if !enabled {
		config.turnstileSecret = ""
		config.turnstileHostname = ""
		return nil
	}
	if config.turnstileSecret, err = requiredSecretEnvironment("AUTH_TURNSTILE_SECRET_KEY"); err != nil {
		return err
	}
	if config.turnstileHostname, err = requiredEnvironment("AUTH_TURNSTILE_HOSTNAME"); err != nil {
		return err
	}
	return nil
}

func loadHostRuntimeSMTPConfig(config *hostRuntimeConfig) error {
	var err error
	if config.smtpHost, err = requiredEnvironment("AUTH_SMTP_HOST"); err != nil {
		return err
	}
	port, err := requiredEnvironment("AUTH_SMTP_PORT")
	if err != nil {
		return err
	}
	config.smtpPort, err = strconv.Atoi(port)
	if err != nil || config.smtpPort < 1 || config.smtpPort > 65535 {
		return errors.New("auth runtime: AUTH_SMTP_PORT must be a valid TCP port")
	}
	if config.smtpUsername, err = requiredEnvironment("AUTH_SMTP_USERNAME"); err != nil {
		return err
	}
	if config.smtpPassword, err = requiredSecretEnvironment("AUTH_SMTP_PASSWORD"); err != nil {
		return err
	}
	if config.smtpFrom, err = requiredEnvironment("AUTH_SMTP_FROM"); err != nil {
		return err
	}
	if config.smtpTLSMode, err = requiredEnvironment("AUTH_SMTP_TLS_MODE"); err != nil {
		return err
	}
	return nil
}

func loadHostRuntimeRateLimitConfig(config *hostRuntimeConfig) error {
	var err error
	if config.rateLimitRPS, err = optionalFloatEnvironment("AUTH_RATE_LIMIT_RPS", 1); err != nil {
		return err
	}
	if config.rateLimitBurst, err = optionalIntEnvironment("AUTH_RATE_LIMIT_BURST", 5); err != nil {
		return err
	}
	if config.targetLimitRPS, err = optionalFloatEnvironment("AUTH_TARGET_LIMIT_RPS", 0.1); err != nil {
		return err
	}
	if config.targetLimitBurst, err = optionalIntEnvironment("AUTH_TARGET_LIMIT_BURST", 3); err != nil {
		return err
	}
	key, err := requiredSecretEnvironment("AUTH_RATE_LIMIT_HMAC_KEY")
	if err != nil {
		return err
	}
	if len(key) < 32 {
		return errors.New("auth runtime: AUTH_RATE_LIMIT_HMAC_KEY must contain at least 32 bytes")
	}
	config.rateLimitHMACKey = []byte(key)
	config.trustedProxyCIDRs, err = proxyCIDRsFromEnvironment()
	return err
}

func validateHostRuntimeConfig(config hostRuntimeConfig) error {
	validators := []func(hostRuntimeConfig) error{
		validateHostRuntimeRegistration,
		validateHostRuntimeDatabases,
		validateHostRuntimeOriginAndCookies,
		validateHostRuntimeSessionLifetime,
		validateHostRuntimeTurnstile,
		validateHostRuntimeMFA,
		validateHostRuntimeSMTP,
		validateHostRuntimeRateLimits,
	}
	for _, validate := range validators {
		if err := validate(config); err != nil {
			return err
		}
	}
	return nil
}

func validateHostRuntimeRegistration(config hostRuntimeConfig) error {
	if config.emailVerification != auth.VerificationDisabled && config.emailVerification != auth.VerificationOptional && config.emailVerification != auth.VerificationRequired {
		return errors.New("auth runtime: AUTH_EMAIL_VERIFICATION_MODE must be disabled, optional, or required")
	}
	if config.registrationEnabled && !config.termsRequired {
		return errors.New("auth runtime: AUTH_TERMS_REQUIRED must be true while password registration is enabled")
	}
	if config.registrationEnabled && config.emailVerification != auth.VerificationRequired {
		return errors.New("auth runtime: AUTH_EMAIL_VERIFICATION_MODE must be required while password registration is enabled")
	}
	return nil
}

func validateHostRuntimeDatabases(config hostRuntimeConfig) error {
	if err := validateDatabaseURL(config.databaseURL, config.allowInsecureCookies); err != nil {
		return err
	}
	return validateRedisURL(config.redisURL, config.allowInsecureCookies)
}

func validateHostRuntimeOriginAndCookies(config hostRuntimeConfig) error {
	if _, err := validateHostRuntimeOrigin(config); err != nil {
		return err
	}
	return validateHostRuntimeCookieNames(config)
}

func validateHostRuntimeOrigin(config hostRuntimeConfig) (bool, error) {
	origin, err := url.Parse(config.publicOrigin)
	if err != nil || !origin.IsAbs() || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return false, errors.New("auth runtime: AUTH_PUBLIC_ORIGIN must be an absolute origin without a path, query, or fragment")
	}
	host := strings.ToLower(origin.Hostname())
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if origin.Scheme != runtimeHTTPSScheme && (!config.allowInsecureCookies || origin.Scheme != runtimeHTTPScheme || !loopback) {
		return false, errors.New("auth runtime: AUTH_PUBLIC_ORIGIN must use HTTPS except for explicitly insecure loopback development")
	}
	if config.allowInsecureCookies && !loopback {
		return false, errors.New("auth runtime: insecure browser cookies are allowed only for localhost or a loopback IP")
	}
	return loopback, nil
}

func validateHostRuntimeCookieNames(config hostRuntimeConfig) error {
	if !validRuntimeCookieName(config.sessionCookieName) || !validRuntimeCookieName(config.csrfCookieName) {
		return errors.New("auth runtime: session and CSRF cookie names must be valid HTTP cookie names")
	}
	if config.sessionCookieName == config.csrfCookieName {
		return errors.New("auth runtime: session and CSRF cookie names must be different")
	}
	if config.allowInsecureCookies && (strings.HasPrefix(config.sessionCookieName, "__Host-") || strings.HasPrefix(config.sessionCookieName, "__Secure-") || strings.HasPrefix(config.csrfCookieName, "__Host-") || strings.HasPrefix(config.csrfCookieName, "__Secure-")) {
		return errors.New("auth runtime: insecure development cookies must not use __Host- or __Secure- prefixes")
	}
	if !config.allowInsecureCookies && (!strings.HasPrefix(config.sessionCookieName, "__Host-") || !strings.HasPrefix(config.csrfCookieName, "__Host-")) {
		return errors.New("auth runtime: Secure production cookies must use __Host- names")
	}
	return nil
}

func validateHostRuntimeSessionLifetime(config hostRuntimeConfig) error {
	if config.sessionAbsoluteLife <= 0 || config.sessionIdleLife <= 0 || config.sessionIdleLife > config.sessionAbsoluteLife {
		return errors.New("auth runtime: session lifetimes must be positive and idle lifetime no longer than absolute lifetime")
	}
	return nil
}

func validateHostRuntimeTurnstile(config hostRuntimeConfig) error {
	if !config.turnstileEnabled {
		return nil
	}
	if config.turnstileSecret == "" {
		return errors.New("auth runtime: AUTH_TURNSTILE_SECRET_KEY is required when AUTH_TURNSTILE_ENABLED is true")
	}
	if config.turnstileHostname == "" {
		return errors.New("auth runtime: AUTH_TURNSTILE_HOSTNAME is required when AUTH_TURNSTILE_ENABLED is true")
	}
	if _, err := auth.NewCloudflareTurnstileVerifier(auth.CloudflareTurnstileConfig{
		SecretKey: config.turnstileSecret, ExpectedHostname: config.turnstileHostname,
	}); err != nil {
		return fmt.Errorf("auth runtime: configure Cloudflare Turnstile: %w", err)
	}
	origin, err := url.Parse(config.publicOrigin)
	if err != nil {
		return errors.New("auth runtime: AUTH_PUBLIC_ORIGIN must be an absolute origin without a path, query, or fragment")
	}
	host := strings.ToLower(origin.Hostname())
	if !strings.EqualFold(host, config.turnstileHostname) {
		return errors.New("auth runtime: AUTH_TURNSTILE_HOSTNAME must match AUTH_PUBLIC_ORIGIN's hostname")
	}
	return nil
}

func validateHostRuntimeMFA(config hostRuntimeConfig) error {
	if len(config.mfaPepper) < 32 {
		return errors.New("auth runtime: AUTH_MFA_PEPPER must contain at least 32 bytes and remain stable across replicas")
	}
	return nil
}

func validateHostRuntimeSMTP(config hostRuntimeConfig) error {
	if config.smtpTLSMode != smtpTLSModeStartTLS && config.smtpTLSMode != smtpTLSModeImplicit {
		return errors.New("auth runtime: AUTH_SMTP_TLS_MODE must be starttls or implicit")
	}
	if config.smtpHost == "" || strings.ContainsAny(config.smtpHost, " \t\r\n\x00:/") {
		return errors.New("auth runtime: AUTH_SMTP_HOST must be a hostname without a scheme or port")
	}
	if (config.smtpTLSMode == smtpTLSModeImplicit && config.smtpPort != 465) || (config.smtpTLSMode == smtpTLSModeStartTLS && config.smtpPort == 465) {
		return errors.New("auth runtime: use SMTP port 465 with implicit TLS or a non-465 port with STARTTLS")
	}
	return nil
}

func validateHostRuntimeRateLimits(config hostRuntimeConfig) error {
	if config.rateLimitRPS <= 0 || config.rateLimitBurst < 1 || config.targetLimitRPS <= 0 || config.targetLimitBurst < 1 {
		return errors.New("auth runtime: rate-limit rates and bursts must be positive")
	}
	if len(config.rateLimitHMACKey) < 32 {
		return errors.New("auth runtime: rate-limit HMAC key must contain at least 32 bytes")
	}
	return nil
}

func validateDatabaseURL(databaseURL string, allowInsecure bool) error {
	parsed, err := url.Parse(databaseURL)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Hostname() == "" {
		return errors.New("auth runtime: DATABASE_URL must be a PostgreSQL URL")
	}
	sslMode := parsed.Query().Get("sslmode")
	if sslMode == "verify-full" {
		return nil
	}
	loopback := strings.EqualFold(parsed.Hostname(), "localhost")
	if ip := net.ParseIP(parsed.Hostname()); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if allowInsecure && loopback && (sslMode == "disable" || sslMode == "require" || sslMode == "") {
		return nil
	}
	return errors.New("auth runtime: PostgreSQL DATABASE_URL must set sslmode=verify-full; only explicitly insecure loopback development may disable verification")
}

func validateRedisURL(redisURL string, allowInsecure bool) error {
	parsed, err := url.Parse(redisURL)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "rediss" && parsed.Scheme != "redis") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("auth runtime: AUTH_REDIS_URL must be a Redis URL without query options or fragments")
	}
	if parsed.Scheme == "rediss" {
		return nil
	}
	host := strings.ToLower(parsed.Hostname())
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if allowInsecure && loopback {
		return nil
	}
	return errors.New("auth runtime: AUTH_REDIS_URL must use rediss://; only explicitly insecure loopback development may disable TLS")
}

func normalizePublicOrigin(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("AUTH_PUBLIC_ORIGIN must be an absolute origin without a path, query, or fragment")
	}
	scheme := strings.ToLower(parsed.Scheme)
	hostname := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (scheme == runtimeHTTPSScheme && port == "443") || (scheme == runtimeHTTPScheme && port == "80") {
		port = ""
	}
	host := hostname
	if port != "" {
		host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	return scheme + "://" + host, nil
}

func requiredEnvironment(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("auth runtime: required environment variable %s is not set", name)
	}
	return strings.TrimSpace(value), nil
}

func requiredSecretEnvironment(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("auth runtime: required environment variable %s is not set", name)
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", fmt.Errorf("auth runtime: %s contains unsupported control characters", name)
	}
	return value, nil
}

func optionalEnvironment(name string) string {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return ""
	}
	return strings.TrimSpace(value)
}

func requiredBoolEnvironment(name string) (bool, error) {
	value, err := requiredEnvironment(name)
	if err != nil {
		return false, err
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("auth runtime: %s must be true or false", name)
	}
	return parsed, nil
}

func optionalBoolEnvironment(name string, fallback bool) (bool, error) {
	value, ok := os.LookupEnv(name)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return false, fmt.Errorf("auth runtime: %s must be true or false", name)
	}
	return parsed, nil
}

func optionalDurationEnvironment(name string, fallback time.Duration) (time.Duration, error) {
	value := optionalEnvironment(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("auth runtime: %s must be a positive Go duration such as 12h or 720h", name)
	}
	return parsed, nil
}

func optionalIntEnvironment(name string, fallback int) (int, error) {
	value := optionalEnvironment(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 0, fmt.Errorf("auth runtime: %s must be a positive integer", name)
	}
	return parsed, nil
}

func optionalFloatEnvironment(name string, fallback float64) (float64, error) {
	value := optionalEnvironment(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("auth runtime: %s must be a positive number", name)
	}
	return parsed, nil
}

func proxyCIDRsFromEnvironment() ([]netip.Prefix, error) {
	value, ok := os.LookupEnv("AUTH_TRUSTED_PROXY_CIDRS")
	if !ok || strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for item := range strings.SplitSeq(value, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, errors.New("auth runtime: AUTH_TRUSTED_PROXY_CIDRS contains an invalid CIDR")
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func validRuntimeCookieName(name string) bool {
	if name == "" {
		return false
	}
	return (&http.Cookie{Name: name}).Valid() == nil //nolint:gosec // Validates cookie-name syntax only; this value is never emitted.
}
