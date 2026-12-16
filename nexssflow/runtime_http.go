package nexssflow

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/nexssp/auth"
)

const authRuntimeMaxBodyBytes = 16 << 10

type hostRequestBoundary struct {
	origin         string
	csrfCookieName string
}

func (boundary *hostRequestBoundary) AuthorizeAuthRequest(ctx context.Context, operation auth.BoundaryOperation, request *http.Request, _ string) error {
	if ctx == nil || request == nil {
		return auth.ErrRequestDenied
	}
	actual, ok := authOperationForRequest(request)
	if !ok || actual != operation {
		return auth.ErrRequestDenied
	}
	return boundary.validateOriginAndCSRF(request)
}

func (boundary *hostRequestBoundary) validateOriginAndCSRF(request *http.Request) error {
	if boundary == nil || request == nil {
		return auth.ErrRequestDenied
	}
	if request.Header.Get("Origin") != boundary.origin {
		return auth.ErrRequestDenied
	}
	if fetchSite := request.Header.Get("Sec-Fetch-Site"); fetchSite != "" && fetchSite != "same-origin" {
		return auth.ErrRequestDenied
	}
	cookieToken, unique := uniqueCookieValue(request, boundary.csrfCookieName)
	headerToken := request.Header.Get("X-Csrf-Token")
	if !unique || !validCSRFCookieValue(cookieToken) || headerToken == "" || len(headerToken) > 128 || !hmac.Equal([]byte(cookieToken), []byte(headerToken)) {
		return auth.ErrRequestDenied
	}
	return nil
}

type runtimeActionBoundary struct {
	requests auth.RequestBoundary
}

func (boundary *runtimeActionBoundary) AuthorizeAuthFlowAction(ctx context.Context, operation auth.BoundaryOperation, turnstileToken string) error {
	if boundary == nil || boundary.requests == nil {
		return auth.ErrRequestDenied
	}
	exchange, ok := auth.HTTPExchangeFromContext(ctx)
	if !ok {
		return auth.ErrRequestDenied
	}
	return boundary.requests.AuthorizeAuthRequest(ctx, operation, exchange.Request, turnstileToken)
}

func authOperationForRequest(request *http.Request) (auth.BoundaryOperation, bool) {
	if request == nil || request.URL == nil {
		return "", false
	}
	switch request.Method + " " + request.URL.EscapedPath() {
	case "POST /auth/login":
		return auth.BoundaryLogin, true
	case "POST /auth/login/mfa":
		return auth.BoundaryMFAVerify, true
	case "PUT /auth/mfa/settings":
		return auth.BoundaryMFASettings, true
	case "POST /auth/register":
		return auth.BoundaryRegister, true
	case "POST /auth/logout":
		return auth.BoundaryLogout, true
	case "POST /auth/password/forgot", "POST /auth/password/reset":
		return auth.BoundaryPasswordReset, true
	case "POST /auth/email/verify", "POST /auth/email/resend":
		return auth.BoundaryEmailVerify, true
	default:
		return "", false
	}
}

func (runtime *authHostRuntime) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, r *http.Request) {
		setAuthResponseHeaders(writer)
		if runtime == nil || runtime.isClosed() {
			writeAuthRuntimeError(writer, http.StatusServiceUnavailable, "Authentication service is temporarily unavailable.")
			return
		}
		if runtime.config.developmentOnly && !isLoopbackRemoteAddress(r.RemoteAddr) {
			writeAuthRuntimeError(writer, http.StatusForbidden, "This local authentication service accepts loopback clients only.")
			return
		}
		if r.Method == http.MethodGet && (r.URL.EscapedPath() == "/health/live" || r.URL.EscapedPath() == "/health/ready") {
			next.ServeHTTP(writer, r)
			return
		}

		exchangeRequest := auth.RequestWithHTTPExchange(r, writer)
		preparedRequest, ok := runtime.prepareRequest(writer, exchangeRequest)
		if !ok {
			return
		}

		sessionCookie, unique := uniqueCookieValue(preparedRequest, runtime.config.sessionCookieName)
		if !unique {
			writeAuthRuntimeError(writer, http.StatusBadRequest, "Duplicate session cookies were rejected.")
			return
		}
		userID := ""
		if sessionCookie != "" {
			account, authenticated, err := resolveCurrentBrowserAccount(r.Context(), preparedRequest, writer, runtime.service)
			if err != nil {
				writeAuthRuntimeError(writer, http.StatusServiceUnavailable, "Authentication service is temporarily unavailable.")
				return
			}
			if authenticated {
				userID = account.ID
			}
		}
		preparedRequest = withAuthHTTPMiddlewareContext(preparedRequest, userID)
		preparedRequest, err := withRuntimeDependenciesOnRequest(preparedRequest, runtime.service, runtime.actionBoundary)
		if err != nil {
			writeAuthRuntimeError(writer, http.StatusServiceUnavailable, "Authentication service is temporarily unavailable.")
			return
		}
		next.ServeHTTP(writer, preparedRequest)
	})
}

func resolveCurrentBrowserAccount(ctx context.Context, request *http.Request, writer http.ResponseWriter, service *auth.Service) (auth.Account, bool, error) {
	if ctx == nil || request == nil || writer == nil || service == nil {
		return auth.Account{}, false, errors.New("nexssflow: browser session lookup requires an HTTP exchange and Auth service")
	}
	return service.CurrentBrowserAccount(auth.WithHTTPExchange(ctx, request, writer))
}

func withAuthHTTPMiddlewareContext(request *http.Request, userID string) *http.Request {
	if request == nil {
		return nil
	}
	return request.WithContext(withResolvedBrowserSession(request.Context(), userID))
}

func withRuntimeDependenciesOnRequest(request *http.Request, service *auth.Service, boundary ActionBoundary) (*http.Request, error) {
	if request == nil {
		return nil, errors.New("nexssflow: HTTP request is required for runtime dependencies")
	}
	dependencies, err := newRuntimeDependencies(service, boundary)
	if err != nil {
		return nil, err
	}
	ctx := context.WithValue(request.Context(), runtimeDependenciesKey{}, dependencies)
	return request.WithContext(ctx), nil
}

func (runtime *authHostRuntime) prepareRequest(writer http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	operation, isAuthOperation := authOperationForRequest(r)
	if isAuthOperation {
		if err := runtime.baseBoundary.validateOriginAndCSRF(r); err != nil {
			writeAuthRuntimeError(writer, http.StatusForbidden, "Authentication request was not accepted.")
			return nil, false
		}
		ctx, err := runtime.requestBoundary.PreflightAuthRequest(r.Context(), operation, r)
		if err != nil {
			writeBoundaryError(writer, err)
			return nil, false
		}
		r = r.WithContext(ctx)
		if err := runtime.applyTargetRateLimit(writer, r, operation); err != nil {
			writeBoundaryError(writer, err)
			return nil, false
		}
	} else if isStateChangingMethod(r.Method) {
		if err := runtime.baseBoundary.validateOriginAndCSRF(r); err != nil {
			writeAuthRuntimeError(writer, http.StatusForbidden, "Request origin or security token was not accepted.")
			return nil, false
		}
	} else if origin := r.Header.Get("Origin"); origin != "" && origin != runtime.config.publicOrigin {
		writeAuthRuntimeError(writer, http.StatusForbidden, "Request origin was not accepted.")
		return nil, false
	}
	if r.Method == http.MethodGet && r.URL.EscapedPath() == "/auth/session" {
		if err := runtime.ensureCSRFCookie(writer, r); err != nil {
			writeAuthRuntimeError(writer, http.StatusInternalServerError, "Could not initialize the browser security token.")
			return nil, false
		}
	}
	return r, true
}

func isLoopbackRemoteAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (runtime *authHostRuntime) ensureCSRFCookie(writer http.ResponseWriter, request *http.Request) error {
	value, unique := uniqueCookieValue(request, runtime.config.csrfCookieName)
	if !unique {
		return errors.New("duplicate CSRF cookies")
	}
	if validCSRFCookieValue(value) {
		return nil
	}
	token, err := auth.NewOpaqueToken()
	if err != nil {
		return err
	}
	now := time.Now()
	expires := now.Add(12 * time.Hour)
	http.SetCookie(writer, &http.Cookie{ //nolint:gosec // Double-submit CSRF validation requires the browser to read this non-credential token.
		Name: runtime.config.csrfCookieName, Value: token.Value, Path: "/",
		Expires: expires, MaxAge: int(expires.Sub(now) / time.Second),
		Secure: !runtime.config.allowInsecureCookies, HttpOnly: false,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func validCSRFCookieValue(value string) bool {
	if len(value) != 43 {
		return false
	}
	for _, char := range value {
		if (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

func uniqueCookieValue(request *http.Request, name string) (string, bool) {
	if request == nil || name == "" {
		return "", false
	}
	value := ""
	found := false
	for _, cookie := range request.Cookies() {
		if cookie.Name != name {
			continue
		}
		if found {
			return "", false
		}
		found = true
		value = cookie.Value
	}
	return value, true
}

func (runtime *authHostRuntime) applyTargetRateLimit(writer http.ResponseWriter, request *http.Request, operation auth.BoundaryOperation) error {
	if request == nil || request.Body == nil || request.URL == nil || request.URL.EscapedPath() == "/auth/logout" {
		return nil
	}
	if request.ContentLength > authRuntimeMaxBodyBytes {
		writeAuthRuntimeError(writer, http.StatusRequestEntityTooLarge, "Authentication request is too large.")
		return errAuthBodyHandled
	}
	contentType := strings.TrimSpace(strings.Split(request.Header.Get("Content-Type"), ";")[0])
	if contentType != "application/json" {
		writeAuthRuntimeError(writer, http.StatusUnsupportedMediaType, "Send a JSON authentication request.")
		return errAuthBodyHandled
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, authRuntimeMaxBodyBytes+1))
	if err != nil {
		writeAuthRuntimeError(writer, http.StatusBadRequest, "Authentication request could not be read.")
		return errAuthBodyHandled
	}
	if len(body) > authRuntimeMaxBodyBytes {
		writeAuthRuntimeError(writer, http.StatusRequestEntityTooLarge, "Authentication request is too large.")
		return errAuthBodyHandled
	}
	request.Body = io.NopCloser(bytes.NewReader(body))

	target := authRateLimitTarget(body, request)
	if target == "" || len(target) > 512 {
		return nil
	}
	identity := keyedRateLimitIdentity(runtime.config.rateLimitHMACKey, target)
	allowed, err := runtime.targetLimiter.Allow(request.Context(), string(operation)+":"+identity)
	if err != nil {
		return fmt.Errorf("%w: target rate-limit backend failed: %w", auth.ErrRateLimiterUnavailable, err)
	}
	if !allowed {
		return auth.ErrRateLimited
	}
	return nil
}

func authRateLimitTarget(body []byte, request *http.Request) string {
	if request == nil || request.URL == nil {
		return ""
	}
	var payload struct {
		Credentials struct {
			Email      string `json:"email"`
			Identifier string `json:"identifier"`
		} `json:"credentials"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return "" // The NFlow request schema reports malformed JSON without exposing it.
	}
	target := ""
	switch request.Method + " " + request.URL.EscapedPath() {
	case "POST /auth/login":
		target = payload.Credentials.Identifier
	case "POST /auth/register", "POST /auth/password/forgot", "POST /auth/email/resend":
		target = payload.Credentials.Email
	}
	return strings.ToLower(strings.TrimSpace(target))
}

var errAuthBodyHandled = errors.New("auth request rejected before body dispatch")

func writeBoundaryError(writer http.ResponseWriter, err error) {
	if errors.Is(err, errAuthBodyHandled) {
		return
	}
	status := http.StatusForbidden
	if errors.Is(err, auth.ErrRateLimited) {
		status = http.StatusTooManyRequests
	} else if errors.Is(err, auth.ErrRateLimiterUnavailable) {
		status = http.StatusServiceUnavailable
	}
	writeAuthRuntimeError(writer, status, "Authentication request was not accepted.")
}

func writeAuthRuntimeError(writer http.ResponseWriter, status int, message string) {
	setAuthResponseHeaders(writer)
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	if err := json.NewEncoder(writer).Encode(map[string]string{"error": message}); err != nil {
		slog.Default().Error("write Auth runtime error response", "error", err)
	}
}

func setAuthResponseHeaders(writer http.ResponseWriter) {
	writer.Header().Set("Cache-Control", "no-store, max-age=0")
	writer.Header().Set("Pragma", "no-cache")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("X-Frame-Options", "DENY")
	writer.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
}

func isStateChangingMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func trustedClientIP(request *http.Request, trustedProxyCIDRs []netip.Prefix) (netip.Addr, error) {
	if request == nil {
		return netip.Addr{}, errors.New("missing HTTP request")
	}
	remoteHost := request.RemoteAddr
	if host, _, err := net.SplitHostPort(request.RemoteAddr); err == nil {
		remoteHost = host
	}
	remote, err := netip.ParseAddr(strings.Trim(remoteHost, "[]"))
	if err != nil {
		return netip.Addr{}, errors.New("connected peer address is invalid")
	}
	remote = remote.Unmap()
	if !ipInPrefixes(remote, trustedProxyCIDRs) {
		return remote, nil
	}
	forwarded := request.Header.Get("X-Forwarded-For")
	if forwarded == "" {
		return netip.Addr{}, errors.New("trusted proxy did not provide X-Forwarded-For")
	}
	chain := make([]netip.Addr, 0, 4)
	for item := range strings.SplitSeq(forwarded, ",") {
		address, parseErr := netip.ParseAddr(strings.TrimSpace(item))
		if parseErr != nil {
			return netip.Addr{}, errors.New("trusted proxy supplied an invalid X-Forwarded-For chain")
		}
		chain = append(chain, address.Unmap())
	}
	chain = append(chain, remote)
	for index := range slices.Backward(chain) {
		if ipInPrefixes(chain[index], trustedProxyCIDRs) {
			continue
		}
		return chain[index], nil
	}
	return netip.Addr{}, errors.New("trusted proxy chain did not identify a client address")
}

func ipInPrefixes(address netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func keyedRateLimitIdentity(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

var (
	_ auth.RequestBoundary = (*hostRequestBoundary)(nil)
	_ ActionBoundary       = (*runtimeActionBoundary)(nil)
)
