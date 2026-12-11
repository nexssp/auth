package nexssflow

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/auth"
)

func testHostRuntimeConfig() hostRuntimeConfig {
	databaseURL := (&url.URL{
		Scheme: "postgres", User: url.UserPassword("user", strings.Repeat("p", 8)),
		Host: "db.example.test", Path: "/auth", RawQuery: "sslmode=verify-full",
	}).String()
	redisURL := (&url.URL{
		Scheme: "rediss", User: url.UserPassword("", strings.Repeat("r", 8)),
		Host: "redis.example.test:6380", Path: "/0",
	}).String()
	return hostRuntimeConfig{
		databaseURL:         databaseURL,
		redisURL:            redisURL,
		publicOrigin:        "https://accounts.example.test",
		turnstileSecret:     "turnstile-secret",
		turnstileHostname:   "accounts.example.test",
		emailVerification:   "required",
		registrationEnabled: true,
		termsRequired:       true,
		sessionCookieName:   "__Host-nexss_session",
		csrfCookieName:      "__Host-nflow_csrf",
		sessionAbsoluteLife: 30 * 24 * time.Hour,
		sessionIdleLife:     12 * time.Hour,
		smtpHost:            "smtp.example.test",
		smtpPort:            587,
		smtpUsername:        "mailer",
		smtpPassword:        "smtp-secret",
		smtpFrom:            "NFlow <auth@example.test>",
		smtpTLSMode:         "starttls",
		rateLimitRPS:        1,
		rateLimitBurst:      5,
		targetLimitRPS:      0.1,
		targetLimitBurst:    3,
		rateLimitHMACKey:    []byte(strings.Repeat("k", 32)),
	}
}

func TestValidateHostRuntimeConfigRequiresProductionTransportSecurity(t *testing.T) {
	config := testHostRuntimeConfig()
	if err := validateHostRuntimeConfig(config); err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}

	tests := []struct {
		name   string
		change func(*hostRuntimeConfig)
	}{
		{"database TLS verification", func(config *hostRuntimeConfig) {
			config.databaseURL = "postgres://user:secret@db.example.test/auth?sslmode=require"
		}},
		{"remote Redis without TLS", func(config *hostRuntimeConfig) { config.redisURL = "redis://redis.example.test:6379/0" }},
		{"non-HTTPS public origin", func(config *hostRuntimeConfig) { config.publicOrigin = "http://accounts.example.test" }},
		{"non-host-only session cookie", func(config *hostRuntimeConfig) { config.sessionCookieName = "session" }},
		{"mismatched Turnstile hostname", func(config *hostRuntimeConfig) { config.turnstileHostname = "other.example.test" }},
		{"idle lifetime longer than absolute", func(config *hostRuntimeConfig) { config.sessionIdleLife = 31 * 24 * time.Hour }},
		{"SMTP port and TLS mode mismatch", func(config *hostRuntimeConfig) { config.smtpPort = 465 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := testHostRuntimeConfig()
			test.change(&config)
			if err := validateHostRuntimeConfig(config); err == nil {
				t.Fatal("invalid production config accepted")
			}
		})
	}
}

func TestValidateHostRuntimeConfigAllowsOnlyExplicitLoopbackDevelopment(t *testing.T) {
	config := testHostRuntimeConfig()
	config.allowInsecureCookies = true
	config.databaseURL = "postgres://user:secret@127.0.0.1/auth?sslmode=disable"
	config.redisURL = "redis://localhost:6379/0"
	config.publicOrigin = "http://127.0.0.1:5173"
	config.turnstileHostname = "127.0.0.1"
	config.sessionCookieName = "nflow_session"
	config.csrfCookieName = "nflow_csrf"
	if err := validateHostRuntimeConfig(config); err != nil {
		t.Fatalf("explicit loopback development config rejected: %v", err)
	}

	config.publicOrigin = "http://192.0.2.10:5173"
	if err := validateHostRuntimeConfig(config); err == nil {
		t.Fatal("insecure cookies accepted on a non-loopback origin")
	}
}

func TestNormalizePublicOrigin(t *testing.T) {
	for input, want := range map[string]string{
		"HTTPS://Accounts.Example.Test:443/": "https://accounts.example.test",
		"http://localhost:5173/":             "http://localhost:5173",
		"https://[::1]:8443":                 "https://[::1]:8443",
	} {
		got, err := normalizePublicOrigin(input)
		if err != nil || got != want {
			t.Errorf("normalizePublicOrigin(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{
		"https://accounts.example.test/path",
		"https://user:pass@accounts.example.test",
		"https://accounts.example.test/?next=/home",
	} {
		if _, err := normalizePublicOrigin(input); err == nil {
			t.Errorf("normalizePublicOrigin(%q) accepted a non-origin URL", input)
		}
	}
}

func TestValidateRedisURLRequiresTLSOutsideLoopbackDevelopment(t *testing.T) {
	if err := validateRedisURL("rediss://redis.example.test:6380/0", false); err != nil {
		t.Fatalf("verified Redis TLS URL rejected: %v", err)
	}
	if err := validateRedisURL("redis://localhost:6379/0", true); err != nil {
		t.Fatalf("loopback development Redis rejected: %v", err)
	}
	for _, test := range []struct {
		url      string
		insecure bool
	}{
		{"redis://redis.example.test:6379/0", true},
		{"redis://localhost:6379/0?skip_verify=true", true},
		{"rediss://redis.example.test:6380/0?skip_verify=true", false},
	} {
		if err := validateRedisURL(test.url, test.insecure); err == nil {
			t.Errorf("validateRedisURL(%q, %v) accepted insecure or unsafe options", test.url, test.insecure)
		}
	}
}

func TestTrustedClientIPUsesOnlyTrustedProxyHeaders(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	request := httptest.NewRequestWithContext(t.Context(), "GET", "https://accounts.example.test/", http.NoBody)
	request.RemoteAddr = "10.0.0.2:443"
	request.Header.Set("X-Forwarded-For", "198.51.100.8, 10.0.0.1")
	got, err := trustedClientIP(request, trusted)
	if err != nil || got.String() != "198.51.100.8" {
		t.Fatalf("trusted proxy chain = %s, %v; want 198.51.100.8", got, err)
	}

	request.RemoteAddr = "203.0.113.7:443"
	request.Header.Set("X-Forwarded-For", "192.0.2.99")
	got, err = trustedClientIP(request, trusted)
	if err != nil || got.String() != "203.0.113.7" {
		t.Fatalf("untrusted peer forwarded header = %s, %v; want peer address", got, err)
	}

	request.RemoteAddr = "10.0.0.2:443"
	request.Header.Set("X-Forwarded-For", "not-an-ip")
	if _, err := trustedClientIP(request, trusted); err == nil {
		t.Fatal("invalid forwarded address from trusted proxy was accepted")
	}
}

func TestHostRequestBoundaryRequiresExactOriginAndDoubleSubmitToken(t *testing.T) {
	boundary := &hostRequestBoundary{origin: "https://accounts.example.test", csrfCookieName: "__Host-nflow_csrf"}
	token := strings.Repeat("A", 43)
	request := httptest.NewRequestWithContext(t.Context(), "POST", "https://accounts.example.test/auth/login", http.NoBody)
	request.Header.Set("Origin", boundary.origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Cookie", boundary.csrfCookieName+"="+token)
	request.Header.Set("X-Csrf-Token", token)
	if err := boundary.AuthorizeAuthRequest(request.Context(), "login", request, "ignored"); err != nil {
		t.Fatalf("valid same-origin CSRF request denied: %v", err)
	}

	request.Header.Set("Origin", "https://attacker.example.test")
	if err := boundary.AuthorizeAuthRequest(request.Context(), "login", request, "ignored"); err == nil {
		t.Fatal("cross-origin credential request accepted")
	}
	request.Header.Set("Origin", boundary.origin)
	request.Header.Set("X-Csrf-Token", strings.Repeat("B", 43))
	if err := boundary.AuthorizeAuthRequest(request.Context(), "login", request, "ignored"); err == nil {
		t.Fatal("mismatched double-submit CSRF token accepted")
	}
	request.Header.Set("Cookie", boundary.csrfCookieName+"=not-an-opaque-token")
	request.Header.Set("X-Csrf-Token", "not-an-opaque-token")
	if err := boundary.AuthorizeAuthRequest(request.Context(), "login", request, "ignored"); err == nil {
		t.Fatal("malformed CSRF token accepted")
	}
}

func TestUniqueCookieValueRejectsDuplicates(t *testing.T) {
	request := httptest.NewRequestWithContext(t.Context(), "GET", "https://accounts.example.test/", http.NoBody)
	request.Header.Add("Cookie", "nflow_csrf=first")
	request.Header.Add("Cookie", "nflow_csrf=second")
	if _, unique := uniqueCookieValue(request, "nflow_csrf"); unique {
		t.Fatal("duplicate cookie values were accepted")
	}
}

func TestPublicRegistrationRequiresEmailVerification(t *testing.T) {
	for _, mode := range []string{"disabled", "optional"} {
		t.Run(mode, func(t *testing.T) {
			config := testHostRuntimeConfig()
			config.emailVerification = auth.EmailVerificationMode(mode)
			if err := validateHostRuntimeConfig(config); err == nil {
				t.Fatalf("public registration accepted email verification mode %q", mode)
			}
		})
	}

	config := testHostRuntimeConfig()
	config.registrationEnabled = false
	config.emailVerification = "optional"
	if err := validateHostRuntimeConfig(config); err != nil {
		t.Fatalf("disabled public registration rejected optional email verification: %v", err)
	}
}
