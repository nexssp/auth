package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/nexssp/testkit"

	"github.com/nexssp/auth/security/ratelimit"
)

type requestLimitStub struct {
	allowed bool
	err     error
	keys    []string
}

func (limiter *requestLimitStub) Allow(_ context.Context, key string) (bool, error) {
	limiter.keys = append(limiter.keys, key)
	return limiter.allowed, limiter.err
}

var _ ratelimit.Limiter = (*requestLimitStub)(nil)

func TestRateLimitedRequestBoundaryNamespacesOperationsAndUsesOverrides(t *testing.T) {
	defaultLimiter := &requestLimitStub{allowed: true}
	registerLimiter := &requestLimitStub{allowed: false}
	next := &fakeBoundary{}
	boundary, err := NewRateLimitedRequestBoundary(next, RateLimitConfig{
		Default: defaultLimiter,
		Operations: map[BoundaryOperation]ratelimit.Limiter{
			BoundaryRegister: registerLimiter,
		},
		Key: func(context.Context, BoundaryOperation, *http.Request) (string, error) {
			return "trusted-client-digest", nil
		},
	})
	if err != nil {
		t.Fatalf("create rate-limited boundary: %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/login", http.NoBody)
	if err := boundary.AuthorizeAuthRequest(request.Context(), BoundaryLogin, request, "challenge"); err != nil {
		t.Fatalf("authorize login: %v", err)
	}
	if got, want := defaultLimiter.keys, []string{"auth:login:trusted-client-digest"}; !equalStrings(got, want) {
		t.Fatalf("default limiter keys = %v, want %v", got, want)
	}
	if len(next.calls) != 1 || next.calls[0] != BoundaryLogin {
		t.Fatalf("host boundary calls = %v, want one login call", next.calls)
	}
	if err := boundary.AuthorizeAuthRequest(request.Context(), BoundaryRegister, request, "challenge"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("register error = %v, want ErrRateLimited", err)
	}
	if got, want := registerLimiter.keys, []string{"auth:register:trusted-client-digest"}; !equalStrings(got, want) {
		t.Fatalf("register limiter keys = %v, want %v", got, want)
	}
	if len(next.calls) != 1 {
		t.Fatalf("host boundary called after rate-limit denial: %v", next.calls)
	}
}

func TestRateLimitedRequestBoundaryFailsClosed(t *testing.T) {
	backendFailure := errors.New("limiter backend failed")
	limiter := &requestLimitStub{err: backendFailure}
	boundary, err := NewRateLimitedRequestBoundary(&fakeBoundary{}, RateLimitConfig{
		Default: limiter,
		Key: func(context.Context, BoundaryOperation, *http.Request) (string, error) {
			return "client", nil
		},
	})
	if err != nil {
		t.Fatalf("create rate-limited boundary: %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/login", http.NoBody)
	if err := boundary.AuthorizeAuthRequest(request.Context(), BoundaryLogin, request, ""); !errors.Is(err, ErrRateLimiterUnavailable) || !errors.Is(err, backendFailure) {
		t.Fatalf("backend failure = %v, want wrapped ErrRateLimiterUnavailable and cause", err)
	}

	boundary, err = NewRateLimitedRequestBoundary(&fakeBoundary{}, RateLimitConfig{
		Default: &requestLimitStub{allowed: true},
		Key: func(context.Context, BoundaryOperation, *http.Request) (string, error) {
			return " ", nil
		},
	})
	if err != nil {
		t.Fatalf("create boundary with empty-key resolver: %v", err)
	}
	if err := boundary.AuthorizeAuthRequest(request.Context(), BoundaryLogin, request, ""); !errors.Is(err, ErrRequestDenied) {
		t.Fatalf("empty trusted key error = %v, want ErrRequestDenied", err)
	}
}

func TestRateLimitedRequestBoundaryRequiresCompleteConfiguration(t *testing.T) {
	key := func(context.Context, BoundaryOperation, *http.Request) (string, error) { return "client", nil }
	for _, config := range []RateLimitConfig{
		{Default: &requestLimitStub{allowed: true}},
		{Key: key},
		{Default: &requestLimitStub{allowed: true}, Key: key, Operations: map[BoundaryOperation]ratelimit.Limiter{"unknown": &requestLimitStub{allowed: true}}},
	} {
		if _, err := NewRateLimitedRequestBoundary(&fakeBoundary{}, config); err == nil {
			t.Fatalf("constructor accepted invalid configuration: %+v", config)
		}
	}
	if _, err := NewRateLimitedRequestBoundary(nil, RateLimitConfig{Default: &requestLimitStub{allowed: true}, Key: key}); err == nil {
		t.Fatal("constructor accepted a nil host boundary")
	}
}

func TestBoundaryOperationForRejectsMalformedOAuthProviderPaths(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		want   BoundaryOperation
		ok     bool
	}{
		{method: http.MethodPost, path: "/auth/oauth/google/begin", want: BoundaryOAuthBegin, ok: true},
		{method: http.MethodGet, path: "/auth/oauth/google/callback", want: BoundaryOAuthCallback, ok: true},
		{method: http.MethodPost, path: "/auth/login/mfa", want: BoundaryMFAVerify, ok: true},
		{method: http.MethodPut, path: "/auth/mfa/settings", want: BoundaryMFASettings, ok: true},
		{method: http.MethodGet, path: "/auth/mfa/settings"},
		{method: http.MethodPost, path: "/auth/oauth/google%2Fattacker/begin", want: BoundaryOAuthBegin, ok: true},
		{method: http.MethodGet, path: "/auth/oauth/google%2Fattacker/callback", want: BoundaryOAuthCallback, ok: true},
		{method: http.MethodPost, path: "/auth/%6Cogin", want: BoundaryLogin, ok: true},
		{method: http.MethodPost, path: "/auth/oauth/a/b/begin"},
		{method: http.MethodPost, path: "/auth/oauth//begin"},
		{method: http.MethodGet, path: "/auth/oauth/a/b/callback"},
		{method: http.MethodPost, path: "/auth/oauth/../begin"},
	} {
		got, ok := boundaryOperationFor(test.method, test.path)
		if got != test.want || ok != test.ok {
			t.Errorf("boundaryOperationFor(%q, %q) = (%q, %v), want (%q, %v)", test.method, test.path, got, ok, test.want, test.ok)
		}
	}
}

func TestHTTPHandlerMapsRateLimitResultsWithTestkit(t *testing.T) {
	for _, test := range []struct {
		name    string
		limiter *requestLimitStub
		status  int
	}{
		{name: "denied", limiter: &requestLimitStub{allowed: false}, status: http.StatusTooManyRequests},
		{name: "backend unavailable", limiter: &requestLimitStub{err: errors.New("offline")}, status: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			boundary, err := NewRateLimitedRequestBoundary(&fakeBoundary{}, RateLimitConfig{
				Default: test.limiter,
				Key: func(context.Context, BoundaryOperation, *http.Request) (string, error) {
					return "trusted-client-digest", nil
				},
			})
			if err != nil {
				t.Fatalf("create rate-limited boundary: %v", err)
			}
			handler, err := NewHTTPHandler(HTTPConfig{Service: &Service{}, Boundary: boundary})
			if err != nil {
				t.Fatalf("create HTTP handler: %v", err)
			}
			suite := testkit.NewWithHandler(t, handler)
			suite.POST("/auth/login", map[string]string{"identifier": "person@example.test", "password": "not-used"}).Do().ExpectStatus(test.status)
		})
	}
}

func TestHTTPHandlerRateLimitsBeforeParsingRequestBody(t *testing.T) {
	limiter := &requestLimitStub{allowed: true}
	next := &fakeBoundary{}
	boundary, err := NewRateLimitedRequestBoundary(next, RateLimitConfig{
		Default: limiter,
		Key: func(context.Context, BoundaryOperation, *http.Request) (string, error) {
			return "trusted-client-digest", nil
		},
	})
	if err != nil {
		t.Fatalf("create rate-limited boundary: %v", err)
	}
	handler, err := NewHTTPHandler(HTTPConfig{Service: &Service{}, Boundary: boundary})
	if err != nil {
		t.Fatalf("create HTTP handler: %v", err)
	}

	malformed := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/login", strings.NewReader("{"))
	malformed.Header.Set("Content-Type", "application/json")
	malformedResponse := httptest.NewRecorder()
	handler.ServeHTTP(malformedResponse, malformed)
	if malformedResponse.Code != http.StatusBadRequest {
		t.Fatalf("malformed request status = %d, want 400", malformedResponse.Code)
	}
	if len(limiter.keys) != 1 {
		t.Fatalf("limiter calls for malformed body = %d, want one pre-body check", len(limiter.keys))
	}
	if len(next.calls) != 0 {
		t.Fatalf("host boundary ran despite malformed body: %v", next.calls)
	}

	limiter.allowed = false
	second := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/login", strings.NewReader(`{"identifier":"person@example.test","password":"unused"}`))
	second.Header.Set("Content-Type", "application/json")
	secondResponse := httptest.NewRecorder()
	handler.ServeHTTP(secondResponse, second)
	if secondResponse.Code != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429 before parsing/authorization", secondResponse.Code)
	}
	if len(limiter.keys) != 2 {
		t.Fatalf("limiter calls after two requests = %d, want exactly two", len(limiter.keys))
	}
}

func TestHTTPHandlerRateLimitsEscapedOAuthPathBeforeParsingBody(t *testing.T) {
	limiter := &requestLimitStub{allowed: true}
	next := &fakeBoundary{}
	boundary, err := NewRateLimitedRequestBoundary(next, RateLimitConfig{
		Default: limiter,
		Key: func(context.Context, BoundaryOperation, *http.Request) (string, error) {
			return "trusted-client-digest", nil
		},
	})
	if err != nil {
		t.Fatalf("create rate-limited boundary: %v", err)
	}
	handler, err := NewHTTPHandler(HTTPConfig{Service: &Service{}, Boundary: boundary})
	if err != nil {
		t.Fatalf("create HTTP handler: %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/oauth/google%2Fattacker/begin", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	if request.URL.Path != "/auth/oauth/google/attacker/begin" || request.URL.EscapedPath() != "/auth/oauth/google%2Fattacker/begin" {
		t.Fatalf("test URL path pair = (%q, %q), want decoded path with escaped slash retained", request.URL.Path, request.URL.EscapedPath())
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("escaped OAuth malformed-body status = %d, want 400 from matched handler", response.Code)
	}
	if got, want := limiter.keys, []string{"auth:oauth_begin:trusted-client-digest"}; !equalStrings(got, want) {
		t.Fatalf("pre-body limiter keys = %v, want %v", got, want)
	}
	if len(next.calls) != 0 {
		t.Fatalf("host authorization ran despite malformed body: %v", next.calls)
	}
}

func TestSecureHTTPHandlerPreservesPreBodyRateLimit(t *testing.T) {
	limiter := &requestLimitStub{allowed: true}
	next := &fakeBoundary{}
	boundary, err := NewRateLimitedRequestBoundary(next, RateLimitConfig{
		Default: limiter,
		Key: func(context.Context, BoundaryOperation, *http.Request) (string, error) {
			return "trusted-client-digest", nil
		},
	})
	if err != nil {
		t.Fatalf("create rate-limited boundary: %v", err)
	}
	handler, err := NewSecureHTTPHandler(HTTPConfig{Service: &Service{}, Boundary: boundary}, turnstileVerifierFunc(func(context.Context, string, string) error {
		t.Fatal("Turnstile verification ran before the malformed request body was rejected")
		return nil
	}))
	if err != nil {
		t.Fatalf("create secure HTTP handler: %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/auth/login", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("malformed request status = %d, want 400", response.Code)
	}
	if len(limiter.keys) != 1 {
		t.Fatalf("limiter calls = %d, want exactly one before body parsing", len(limiter.keys))
	}
	if len(next.calls) != 0 {
		t.Fatalf("host boundary ran despite malformed body: %v", next.calls)
	}
}

func equalStrings(got, want []string) bool {
	return slices.Equal(got, want)
}
