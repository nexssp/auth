package nexssflow

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/compiler/contracts"
	thttpflow "github.com/nexssp/transport/thttp/nexssflow"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/nexssp/auth"
	"github.com/nexssp/auth/security/ratelimit"
)

const (
	ServiceSlotAuthStore          = "auth.store"
	ServiceSlotBrowserSessions    = "auth.browser_sessions"
	ServiceSlotHostPolicy         = "auth.host_policy"
	ServiceSlotEmailDelivery      = "auth.email_delivery"
	ServiceSlotEmailSender        = "auth.email_sender"
	ServiceSlotRequestBoundary    = "auth.request_boundary"
	ServiceSlotActionBoundary     = "auth.action_boundary"
	ServiceSlotHTTPPolicy         = "auth.http_policy"
	ServiceSlotRequestLimiter     = "auth.request_limiter"
	ServiceSlotTargetLimiter      = "auth.target_limiter"
	ServiceSlotService            = "auth.service"
	ServiceSlotHostRuntimeScope   = "auth.host_runtime_scope"
	ServiceSlotHTTPMiddlewareName = "nexss-auth"
)

// TransactionalAuthStore is the cohesive account/token SQL boundary used by the
// Auth service. Implementations must make token consumption and account updates
// part of the same transaction.
type TransactionalAuthStore interface {
	auth.AccountStore
	CreatePasswordAccount(context.Context, auth.RegistrationAttempt, auth.NewPasswordAccount) (auth.Account, error)
	PasswordResetTokens() auth.OneTimeTokens
	EmailVerificationTokens() auth.OneTimeTokens
}

type sessionRuntime interface {
	auth.BrowserSessionHost
	SessionCookieName() string
	SecureCookies() bool
	AbsoluteLifetime() time.Duration
}

type authHTTPPolicy struct {
	PublicOrigin         string
	CSRFTokenCookieName  string
	AllowInsecureCookies bool
	RateLimitHMACKey     []byte
	TrustedProxyCIDRs    []netip.Prefix
}

type runtimeProviderConfig struct {
	Store                   string        `nflow:"store"`
	ExposeAccountList       bool          `nflow:"expose_account_list"`
	SQLitePath              string        `nflow:"sqlite_path" default:"./tmp/auth-dev.db"`
	Sessions                string        `nflow:"sessions"`
	Policy                  string        `nflow:"policy"`
	Mailer                  string        `nflow:"mailer"`
	Delivery                string        `nflow:"delivery"`
	PublicOrigin            string        `nflow:"public_origin"`
	VerificationMode        string        `nflow:"verification_mode"`
	RegistrationEnabled     bool          `nflow:"registration_enabled"`
	TermsRequired           bool          `nflow:"terms_required"`
	SessionCookieName       string        `nflow:"session_cookie_name" default:"nflow_session"`
	CSRFCookieName          string        `nflow:"csrf_cookie_name" default:"nflow_csrf"`
	AllowInsecureCookies    bool          `nflow:"allow_insecure_cookies"`
	SessionAbsoluteLifetime time.Duration `nflow:"session_absolute_lifetime" default:"24h"`
	SessionIdleLifetime     time.Duration `nflow:"session_idle_lifetime" default:"12h"`
	SMTPHost                string        `nflow:"smtp_host"`
	SMTPPort                int           `nflow:"smtp_port"`
	SMTPUsername            string        `nflow:"smtp_username"`
	SMTPPassword            string        `nflow:"smtp_password"`
	SMTPFrom                string        `nflow:"smtp_from"`
	SMTPTLSMode             string        `nflow:"smtp_tls_mode"`
	RequestLimitRPS         float64       `nflow:"request_limit_rps" default:"1"`
	RequestLimitBurst       int           `nflow:"request_limit_burst" default:"5"`
	TargetLimitRPS          float64       `nflow:"target_limit_rps" default:"0.1"`
	TargetLimitBurst        int           `nflow:"target_limit_burst" default:"3"`
}

func runtimeProviderBundles(opts map[string]string) ([]contracts.ServiceProvider, []string, error) {
	cfg, err := compiler.Decode[runtimeProviderConfig](opts)
	if err != nil {
		return nil, nil, fmt.Errorf("nexssflow: decode Auth provider options: %w", err)
	}
	mode, err := validateRuntimeProviderConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	return buildRuntimeServiceProviders(cfg, mode), []string{ServiceSlotService}, nil
}

func hostRuntimeServiceProvider() contracts.ServiceProvider {
	middlewareSlot := thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName)
	return contracts.ServiceProvider{
		ID:       "auth.provider.host_runtime",
		Provides: []string{ServiceSlotHostRuntimeScope, middlewareSlot},
		New: func(context.Context, contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
			scope := &hostRuntimeScope{}
			return map[string]any{
				ServiceSlotHostRuntimeScope: scope,
				middlewareSlot:              thttpflow.HTTPMiddlewareFactory(newAuthHTTPMiddleware),
			}, func(context.Context) error {
				return scope.close()
			}, nil
		},
	}
}

func validateRuntimeProviderConfig(cfg runtimeProviderConfig) (auth.EmailVerificationMode, error) {
	if err := validateRuntimeProviderSelections(cfg); err != nil {
		return "", err
	}
	if err := validateRuntimeProviderRequiredFields(cfg); err != nil {
		return "", err
	}
	mode := auth.EmailVerificationMode(cfg.VerificationMode)
	if mode != auth.VerificationDisabled && mode != auth.VerificationOptional && mode != auth.VerificationRequired {
		return "", fmt.Errorf("nexssflow: unsupported verification_mode %q", cfg.VerificationMode)
	}
	if cfg.SessionAbsoluteLifetime <= 0 || cfg.SessionIdleLifetime <= 0 || cfg.SessionIdleLifetime > cfg.SessionAbsoluteLifetime {
		return "", errors.New("nexssflow: session lifetimes must be positive and idle lifetime no longer than absolute lifetime")
	}
	if cfg.RequestLimitRPS <= 0 || cfg.RequestLimitBurst < 1 || cfg.TargetLimitRPS <= 0 || cfg.TargetLimitBurst < 1 {
		return "", errors.New("nexssflow: request and target limiter rates and bursts must be positive")
	}
	if err := validateRuntimeHTTPPolicy(cfg); err != nil {
		return "", err
	}
	return mode, nil
}

func validateRuntimeProviderSelections(cfg runtimeProviderConfig) error {
	if cfg.Store != "sqlite" || cfg.Sessions != "memory" || cfg.Policy != "local" || cfg.Mailer != "smtp" || cfg.Delivery != "smtp" {
		return errors.New("nexssflow: configured @require providers must select store=sqlite, sessions=memory, policy=local, mailer=smtp, delivery=smtp")
	}
	return nil
}

func validateRuntimeProviderRequiredFields(cfg runtimeProviderConfig) error {
	if cfg.PublicOrigin == "" || cfg.VerificationMode == "" || cfg.SMTPHost == "" || cfg.SMTPPort < 1 || cfg.SMTPFrom == "" || cfg.SMTPTLSMode == "" {
		return errors.New("nexssflow: public_origin, verification_mode, SMTP host/port/from/TLS mode are required")
	}
	return nil
}

func invalidRuntimeConfigurationProvider(cause error) contracts.ServiceProvider {
	return contracts.ServiceProvider{
		ID:       "auth.provider.invalid_configuration",
		Provides: []string{ServiceSlotService, thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName)},
		New: func(context.Context, contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
			return nil, nil, fmt.Errorf("nexssflow: invalid Auth @require provider configuration: %w", cause)
		},
	}
}

func validateRuntimeHTTPPolicy(cfg runtimeProviderConfig) error {
	origin, err := url.Parse(cfg.PublicOrigin)
	if err != nil || !origin.IsAbs() || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return errors.New("nexssflow: public_origin must be an absolute origin without path, query, or fragment")
	}
	localhost := strings.EqualFold(origin.Hostname(), "localhost")
	if ip := net.ParseIP(origin.Hostname()); ip != nil && ip.IsLoopback() {
		localhost = true
	}
	if origin.Scheme != runtimeHTTPScheme || !localhost || !cfg.AllowInsecureCookies {
		return errors.New("nexssflow: the local Auth provider set is development-only and requires loopback HTTP with allow_insecure_cookies=true")
	}
	if strings.HasPrefix(cfg.SessionCookieName, "__Host-") || strings.HasPrefix(cfg.CSRFCookieName, "__Host-") {
		return errors.New("nexssflow: insecure cookies are allowed only for loopback HTTP and unprefixed cookie names")
	}
	if !validRuntimeCookieName(cfg.SessionCookieName) || !validRuntimeCookieName(cfg.CSRFCookieName) || cfg.SessionCookieName == cfg.CSRFCookieName {
		return errors.New("nexssflow: session and CSRF cookie names must be valid and distinct")
	}
	return nil
}

func prepareRuntimeSQLitePath(value string) (string, error) {
	path := filepath.Clean(value)
	if path == "." || path == "" {
		return "", errors.New("SQLite path is required")
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", fmt.Errorf("create SQLite parent directory: %w", err)
		}
	}
	return path, nil
}

func buildRuntimeServiceProviders(cfg runtimeProviderConfig, mode auth.EmailVerificationMode) []contracts.ServiceProvider {
	return []contracts.ServiceProvider{
		{
			ID: "auth.provider.sqlite", Provides: []string{ServiceSlotAuthStore},
			New: func(ctx context.Context, _ contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				path, pathErr := prepareRuntimeSQLitePath(cfg.SQLitePath)
				if pathErr != nil {
					return nil, nil, pathErr
				}
				db, err := gorm.Open(sqlite.Open(path), &gorm.Config{TranslateError: true})
				if err != nil {
					return nil, nil, fmt.Errorf("open SQLite Auth store: %w", err)
				}
				sqlDB, err := db.DB()
				if err != nil {
					return nil, nil, err
				}
				sqlDB.SetMaxOpenConns(1)
				sqlDB.SetMaxIdleConns(1)
				store, err := auth.NewServiceStore(db, auth.ServiceStoreConfig{
					EmailVerificationMode: mode, RegistrationEnabled: cfg.RegistrationEnabled,
					TermsRequired: cfg.TermsRequired, RejectUnconfiguredInviteCodes: true,
					SessionAbsoluteLife: cfg.SessionAbsoluteLifetime, SessionIdleLife: cfg.SessionIdleLifetime,
					SessionCookieName: cfg.SessionCookieName, AllowInsecureCookies: cfg.AllowInsecureCookies,
				})
				if err != nil {
					_ = sqlDB.Close()
					return nil, nil, err
				}
				if err := store.Migrate(ctx); err != nil {
					_ = sqlDB.Close()
					return nil, nil, fmt.Errorf("migrate SQLite Auth store: %w", err)
				}
				return map[string]any{ServiceSlotAuthStore: TransactionalAuthStore(store)}, func(context.Context) error {
					return sqlDB.Close()
				}, nil
			},
		},
		{
			ID: "auth.provider.memory_sessions", Provides: []string{ServiceSlotBrowserSessions},
			New: func(context.Context, contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				sessions := newMemoryBrowserSessions(cfg.SessionCookieName, cfg.AllowInsecureCookies, cfg.SessionAbsoluteLifetime, cfg.SessionIdleLifetime)
				return map[string]any{ServiceSlotBrowserSessions: sessionRuntime(sessions)}, func(context.Context) error {
					sessions.close()
					return nil
				}, nil
			},
		},
		{
			ID: "auth.provider.local_policy", Provides: []string{ServiceSlotHostPolicy, ServiceSlotRequestBoundary, ServiceSlotActionBoundary, ServiceSlotHTTPPolicy},
			Requires: []string{ServiceSlotAuthStore},
			New: func(_ context.Context, registry contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				store, err := serviceFromRegistry[TransactionalAuthStore](registry, ServiceSlotAuthStore)
				if err != nil {
					return nil, nil, err
				}
				policy := &localHostPolicy{creator: store, mode: mode, registrationEnabled: cfg.RegistrationEnabled, termsRequired: cfg.TermsRequired}
				baseBoundary := &hostRequestBoundary{origin: cfg.PublicOrigin, csrfCookieName: cfg.CSRFCookieName}
				limitKey := make([]byte, 32)
				if _, err := rand.Read(limitKey); err != nil {
					return nil, nil, fmt.Errorf("create per-run rate-limit key: %w", err)
				}
				httpPolicy := authHTTPPolicy{
					PublicOrigin: cfg.PublicOrigin, CSRFTokenCookieName: cfg.CSRFCookieName,
					AllowInsecureCookies: cfg.AllowInsecureCookies, RateLimitHMACKey: limitKey,
				}
				return map[string]any{
					ServiceSlotHostPolicy: policy, ServiceSlotRequestBoundary: baseBoundary,
					ServiceSlotActionBoundary: &runtimeActionBoundary{requests: baseBoundary}, ServiceSlotHTTPPolicy: httpPolicy,
				}, nil, nil
			},
		},
		{
			ID: "auth.provider.email_delivery", Provides: []string{ServiceSlotEmailDelivery},
			New: func(context.Context, contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				delivery, err := NewSMTPAuthEmailDelivery(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPTLSMode)
				if err != nil {
					return nil, nil, err
				}
				return map[string]any{ServiceSlotEmailDelivery: delivery}, nil, nil
			},
		},
		{
			ID: "auth.provider.email_renderer", Provides: []string{ServiceSlotEmailSender}, Requires: []string{ServiceSlotEmailDelivery},
			New: func(_ context.Context, registry contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				delivery, err := serviceFromRegistry[AuthEmailDelivery](registry, ServiceSlotEmailDelivery)
				if err != nil {
					return nil, nil, err
				}
				sender, err := newAuthEmailSender(cfg.PublicOrigin, cfg.SMTPFrom, delivery, cfg.AllowInsecureCookies)
				if err != nil {
					return nil, nil, err
				}
				return map[string]any{ServiceSlotEmailSender: sender}, nil, nil
			},
		},
		{
			ID: "auth.provider.memory_limiters", Provides: []string{ServiceSlotRequestLimiter, ServiceSlotTargetLimiter},
			New: func(context.Context, contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				return map[string]any{
					ServiceSlotRequestLimiter: ratelimit.NewMemoryLimiter(cfg.RequestLimitRPS, cfg.RequestLimitBurst),
					ServiceSlotTargetLimiter:  ratelimit.NewMemoryLimiter(cfg.TargetLimitRPS, cfg.TargetLimitBurst),
				}, nil, nil
			},
		},
		{
			ID: "auth.provider.service", Provides: []string{ServiceSlotService},
			Requires: []string{ServiceSlotAuthStore, ServiceSlotBrowserSessions, ServiceSlotHostPolicy, ServiceSlotEmailSender},
			New: func(_ context.Context, registry contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				store, err := serviceFromRegistry[TransactionalAuthStore](registry, ServiceSlotAuthStore)
				if err != nil {
					return nil, nil, err
				}
				sessions, err := serviceFromRegistry[sessionRuntime](registry, ServiceSlotBrowserSessions)
				if err != nil {
					return nil, nil, err
				}
				policy, err := serviceFromRegistry[auth.HostPolicy](registry, ServiceSlotHostPolicy)
				if err != nil {
					return nil, nil, err
				}
				emails, err := serviceFromRegistry[auth.EmailSender](registry, ServiceSlotEmailSender)
				if err != nil {
					return nil, nil, err
				}
				service, err := auth.NewService(auth.ServiceConfig{
					Accounts: store, Policy: policy, BrowserSessions: sessions,
					BrowserSessionLifetime: func(context.Context, auth.Account) (time.Duration, error) { return sessions.AbsoluteLifetime(), nil },
					Emails:                 emails, PasswordResetTokens: store.PasswordResetTokens(), EmailVerifyTokens: store.EmailVerificationTokens(),
				})
				if err != nil {
					return nil, nil, err
				}
				return map[string]any{ServiceSlotService: service}, nil, nil
			},
		},
		{
			ID: "auth.provider.http_middleware", Provides: []string{thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName)},
			Requires: []string{ServiceSlotService, ServiceSlotActionBoundary, ServiceSlotRequestBoundary, ServiceSlotHTTPPolicy, ServiceSlotRequestLimiter, ServiceSlotTargetLimiter},
			New: func(_ context.Context, registry contracts.ServiceLookup) (map[string]any, contracts.ServiceCleanupFunc, error) {
				factory := thttpflow.HTTPMiddlewareFactory(newAuthHTTPMiddlewareFromRegistry)
				if _, err := serviceFromRegistry[*auth.Service](registry, ServiceSlotService); err != nil {
					return nil, nil, err
				}
				return map[string]any{thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName): factory}, nil, nil
			},
		},
	}
}

func serviceFromRegistry[T any](registry contracts.ServiceLookup, slot string) (T, error) {
	var zero T
	if registry == nil {
		return zero, errors.New("nexssflow: invocation service registry is unavailable")
	}
	value, ok := registry.Get(slot)
	if !ok {
		return zero, fmt.Errorf("nexssflow: required Auth service slot %q is missing", slot)
	}
	typed, ok := value.(T)
	if !ok {
		return zero, fmt.Errorf("nexssflow: Auth service slot %q has type %T", slot, value)
	}
	return typed, nil
}

type localHostPolicy struct {
	creator interface {
		CreatePasswordAccount(context.Context, auth.RegistrationAttempt, auth.NewPasswordAccount) (auth.Account, error)
	}
	mode                auth.EmailVerificationMode
	registrationEnabled bool
	termsRequired       bool
}

func (policy *localHostPolicy) EmailVerificationMode(context.Context) (auth.EmailVerificationMode, error) {
	return policy.mode, nil
}

func (policy *localHostPolicy) CreatePasswordAccount(ctx context.Context, attempt auth.RegistrationAttempt, account auth.NewPasswordAccount) (auth.Account, error) {
	if policy == nil || policy.creator == nil || !policy.registrationEnabled || (policy.termsRequired && !attempt.TermsAccepted) {
		return auth.Account{}, auth.ErrInvalidInput
	}
	return policy.creator.CreatePasswordAccount(ctx, attempt, account)
}

func (policy *localHostPolicy) ProvisionProviderAccount(_ context.Context, _ auth.ProviderIdentity, _ auth.RegistrationAttempt) (auth.Account, error) {
	if policy == nil || policy.creator == nil {
		return auth.Account{}, auth.ErrOAuthUnavailable
	}
	return auth.Account{}, auth.ErrOAuthUnavailable
}

// memoryBrowserSessions is a deliberately development-only, per-process session
// provider. Production deployments should supply a durable shared implementation.
type memoryBrowserSessions struct {
	mu       sync.Mutex
	name     string
	secure   bool
	absolute time.Duration
	idle     time.Duration
	closed   bool
	entries  map[string]memorySessionEntry
}

type memorySessionEntry struct {
	session  auth.BrowserSession
	lastSeen time.Time
}

func newMemoryBrowserSessions(name string, allowInsecureCookies bool, absolute, idle time.Duration) *memoryBrowserSessions {
	return &memoryBrowserSessions{name: name, secure: !allowInsecureCookies, absolute: absolute, idle: idle, entries: make(map[string]memorySessionEntry)}
}
func (s *memoryBrowserSessions) SessionCookieName() string       { return s.name }
func (s *memoryBrowserSessions) SecureCookies() bool             { return s.secure }
func (s *memoryBrowserSessions) AbsoluteLifetime() time.Duration { return s.absolute }
func (s *memoryBrowserSessions) EstablishBrowserSession(ctx context.Context, session auth.BrowserSession) error {
	exchange, ok := auth.HTTPExchangeFromContext(ctx)
	if !ok || exchange.Response == nil {
		return errors.New("auth sessions: active HTTP exchange is required")
	}
	if session.Subject == "" || !session.ExpiresAt.After(time.Now()) {
		return auth.ErrInvalidInput
	}
	token, err := auth.NewOpaqueToken()
	if err != nil {
		return err
	}
	now := time.Now()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("auth sessions: provider is closed")
	}
	s.entries[auth.TokenDigest(token.Value)] = memorySessionEntry{session: session, lastSeen: now}
	s.mu.Unlock()
	setMemoryBrowserSessionCookie(exchange.Response, s.name, token.Value, session.ExpiresAt, int(time.Until(session.ExpiresAt).Seconds()), s.secure)
	return nil
}

func (s *memoryBrowserSessions) CurrentBrowserSession(ctx context.Context) (auth.BrowserSession, bool, error) {
	exchange, ok := auth.HTTPExchangeFromContext(ctx)
	if !ok {
		return auth.BrowserSession{}, false, nil
	}
	cookie, err := exchange.Request.Cookie(s.name)
	if err != nil || cookie.Value == "" {
		return auth.BrowserSession{}, false, nil
	}
	digest, now := auth.TokenDigest(cookie.Value), time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, found := s.entries[digest]
	if s.closed || !found {
		return auth.BrowserSession{}, false, nil
	}
	if !entry.session.ExpiresAt.After(now) || !entry.lastSeen.Add(s.idle).After(now) {
		delete(s.entries, digest)
		setMemoryBrowserSessionCookie(exchange.Response, s.name, "", time.Unix(1, 0), -1, s.secure)
		return auth.BrowserSession{}, false, nil
	}
	entry.lastSeen = now
	s.entries[digest] = entry
	return entry.session, true, nil
}

func (s *memoryBrowserSessions) EndBrowserSession(ctx context.Context) error {
	exchange, ok := auth.HTTPExchangeFromContext(ctx)
	if !ok || exchange.Response == nil {
		return errors.New("auth sessions: active HTTP exchange is required")
	}
	if cookie, err := exchange.Request.Cookie(s.name); err == nil && cookie.Value != "" {
		s.mu.Lock()
		delete(s.entries, auth.TokenDigest(cookie.Value))
		s.mu.Unlock()
	}
	setMemoryBrowserSessionCookie(exchange.Response, s.name, "", time.Unix(1, 0), -1, s.secure)
	return nil
}

func setMemoryBrowserSessionCookie(response http.ResponseWriter, name, value string, expires time.Time, maxAge int, secure bool) {
	// Explicitly insecure cookies are restricted to the loopback-only development provider.
	cookie := &http.Cookie{ //nolint:gosec // Secure may be false only for the validated loopback-only development provider.
		Name: name, Value: value, Path: "/", Expires: expires, MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(response, cookie)
}

func (s *memoryBrowserSessions) close() {
	s.mu.Lock()
	s.closed = true
	clear(s.entries)
	s.mu.Unlock()
}

func newAuthHTTPMiddlewareFromRegistry(ctx context.Context) (func(http.Handler) http.Handler, error) {
	registry, ok := contracts.ServiceRegistryFromContext(ctx)
	if !ok {
		return nil, errors.New("nexssflow: Auth HTTP middleware requires an invocation service registry")
	}
	service, err := serviceFromRegistry[*auth.Service](registry, ServiceSlotService)
	if err != nil {
		return nil, err
	}
	boundary, err := serviceFromRegistry[ActionBoundary](registry, ServiceSlotActionBoundary)
	if err != nil {
		return nil, err
	}
	requestBoundary, err := serviceFromRegistry[auth.RequestBoundary](registry, ServiceSlotRequestBoundary)
	if err != nil {
		return nil, err
	}
	policy, err := serviceFromRegistry[authHTTPPolicy](registry, ServiceSlotHTTPPolicy)
	if err != nil {
		return nil, err
	}
	sessions, err := serviceFromRegistry[sessionRuntime](registry, ServiceSlotBrowserSessions)
	if err != nil {
		return nil, err
	}
	requestLimiter, err := serviceFromRegistry[ratelimit.Limiter](registry, ServiceSlotRequestLimiter)
	if err != nil {
		return nil, err
	}
	targetLimiter, err := serviceFromRegistry[ratelimit.Limiter](registry, ServiceSlotTargetLimiter)
	if err != nil {
		return nil, err
	}
	base, ok := requestBoundary.(*hostRequestBoundary)
	if !ok {
		return nil, fmt.Errorf("nexssflow: request boundary has unsupported HTTP implementation %T", requestBoundary)
	}
	limitedBoundary, err := auth.NewRateLimitedRequestBoundary(base, auth.RateLimitConfig{
		Default: requestLimiter,
		Key: func(_ context.Context, _ auth.BoundaryOperation, request *http.Request) (string, error) {
			ip, ipErr := trustedClientIP(request, policy.TrustedProxyCIDRs)
			if ipErr != nil {
				return "", ipErr
			}
			return keyedRateLimitIdentity(policy.RateLimitHMACKey, ip.String()), nil
		},
	})
	if err != nil {
		return nil, err
	}
	runtime := &authHostRuntime{
		config: hostRuntimeConfig{
			publicOrigin: policy.PublicOrigin, sessionCookieName: sessions.SessionCookieName(),
			csrfCookieName: policy.CSRFTokenCookieName, allowInsecureCookies: policy.AllowInsecureCookies,
			rateLimitHMACKey: policy.RateLimitHMACKey, trustedProxyCIDRs: policy.TrustedProxyCIDRs,
		},
		service: service, baseBoundary: base, requestBoundary: limitedBoundary,
		actionBoundary: boundary, targetLimiter: targetLimiter,
	}
	runtime.config.developmentOnly = true
	return runtime.middleware, nil
}

var (
	_ auth.HostPolicy = (*localHostPolicy)(nil)
	_ sessionRuntime  = (*memoryBrowserSessions)(nil)
)
