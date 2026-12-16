package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestRedisBrowserSessionHostRotationRevocationAndLogout(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	config := defaultServiceStoreTestConfig()
	config.SessionAbsoluteLife = 24 * time.Hour
	config.SessionIdleLife = 2 * time.Hour
	config.Now = func() time.Time { return now }
	server, client, store, sessions, account := newRedisBrowserSessionTestHost(t, config)
	server.SetTime(now)

	firstContext, firstResponse := browserSessionTestExchange(nil)
	if err := sessions.EstablishBrowserSession(firstContext, BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion,
		StartedAt: now, ExpiresAt: now.Add(48 * time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession(): %v", err)
	}
	firstCookie := onlyBrowserSessionTestCookie(t, firstResponse)
	if firstCookie.Name != "__Host-nexss_session" || !firstCookie.Secure || !firstCookie.HttpOnly || firstCookie.SameSite != http.SameSiteLaxMode || firstCookie.Path != "/" || firstCookie.Domain != "" {
		t.Fatalf("unsafe session cookie flags: %#v", firstCookie)
	}
	if !firstCookie.Expires.Equal(now.Add(config.SessionAbsoluteLife)) {
		t.Fatalf("cookie absolute expiry = %v, want %v", firstCookie.Expires, now.Add(config.SessionAbsoluteLife))
	}
	firstKey := redisBrowserSessionKey(TokenDigest(firstCookie.Value))
	if !server.Exists(firstKey) {
		t.Fatal("Redis did not store the browser session by cookie digest")
	}
	stored, err := client.HGetAll(context.Background(), firstKey).Result()
	if err != nil {
		t.Fatalf("HGetAll(session): %v", err)
	}
	if stored["subject"] != account.ID || stored["auth_version"] != "0" {
		t.Fatalf("Redis session identity fields = %#v", stored)
	}
	if strings.Contains(fmt.Sprint(stored), firstCookie.Value) || strings.Contains(firstKey, firstCookie.Value) {
		t.Fatal("Redis session record exposed the raw cookie value")
	}
	var postgresSessionRows int64
	if err := store.db.Model(&serviceStoreSession{}).Count(&postgresSessionRows).Error; err != nil {
		t.Fatalf("count PostgreSQL session rows: %v", err)
	}
	if postgresSessionRows != 0 {
		t.Fatalf("PostgreSQL stored %d browser-session records; want Redis-only records", postgresSessionRows)
	}

	rotatedContext, rotatedResponse := browserSessionTestExchange(firstCookie)
	if err := sessions.EstablishBrowserSession(rotatedContext, BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion,
		StartedAt: now, ExpiresAt: now.Add(48 * time.Hour),
	}); err != nil {
		t.Fatalf("rotating EstablishBrowserSession(): %v", err)
	}
	rotatedCookie := onlyBrowserSessionTestCookie(t, rotatedResponse)
	if rotatedCookie.Value == firstCookie.Value || server.Exists(firstKey) {
		t.Fatal("session rotation did not replace the old Redis record and cookie")
	}
	rotatedKey := redisBrowserSessionKey(TokenDigest(rotatedCookie.Value))
	currentContext, _ := browserSessionTestExchange(rotatedCookie)
	current, active, err := sessions.CurrentBrowserSession(currentContext)
	if err != nil || !active || current.Subject != account.ID {
		t.Fatalf("CurrentBrowserSession() after rotation = (%#v, %t, %v)", current, active, err)
	}

	if err := store.UpdatePasswordAndRevokeAuth(context.Background(), account.ID, "replacement-password-hash"); err != nil {
		t.Fatalf("UpdatePasswordAndRevokeAuth(): %v", err)
	}
	revokedContext, revokedResponse := browserSessionTestExchange(rotatedCookie)
	if _, active, err := sessions.CurrentBrowserSession(revokedContext); err != nil || active {
		t.Fatalf("stale AuthVersion session = (active=%t, err=%v), want inactive", active, err)
	}
	if server.Exists(rotatedKey) {
		t.Fatal("stale AuthVersion session remained in Redis")
	}
	if cookies := revokedResponse.Result().Cookies(); len(cookies) == 0 || cookies[0].MaxAge >= 0 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("stale session cookie was not securely cleared: %#v", cookies)
	}

	updatedAccount, err := store.FindByID(context.Background(), account.ID)
	if err != nil {
		t.Fatalf("FindByID() after password reset: %v", err)
	}
	logoutContext, logoutResponse := browserSessionTestExchange(nil)
	if err := sessions.EstablishBrowserSession(logoutContext, BrowserSession{
		Subject: updatedAccount.ID, AuthVersion: updatedAccount.AuthVersion,
		StartedAt: now, ExpiresAt: now.Add(12 * time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession() before logout: %v", err)
	}
	logoutCookie := onlyBrowserSessionTestCookie(t, logoutResponse)
	logoutKey := redisBrowserSessionKey(TokenDigest(logoutCookie.Value))
	endContext, endResponse := browserSessionTestExchange(logoutCookie)
	if err := sessions.EndBrowserSession(endContext); err != nil {
		t.Fatalf("EndBrowserSession(): %v", err)
	}
	if server.Exists(logoutKey) {
		t.Fatal("logout did not delete the Redis browser-session record")
	}
	if cookies := endResponse.Result().Cookies(); len(cookies) == 0 || cookies[0].MaxAge >= 0 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("logout cookie was not securely cleared: %#v", cookies)
	}
}

func TestRedisBrowserSessionHostRenewsIdleExpiryAndHonorsAbsoluteExpiry(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	config := defaultServiceStoreTestConfig()
	config.SessionAbsoluteLife = 2 * time.Hour
	config.SessionIdleLife = 30 * time.Minute
	config.Now = func() time.Time { return now }
	server, _, _, sessions, account := newRedisBrowserSessionTestHost(t, config)
	server.SetTime(now)

	ctx, response := browserSessionTestExchange(nil)
	if err := sessions.EstablishBrowserSession(ctx, BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion,
		StartedAt: now, ExpiresAt: now.Add(6 * time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession(): %v", err)
	}
	cookie := onlyBrowserSessionTestCookie(t, response)
	if want := now.Add(2 * time.Hour); !cookie.Expires.Equal(want) {
		t.Fatalf("cookie expiry = %v, want absolute cap %v", cookie.Expires, want)
	}

	advance := func(duration time.Duration) {
		now = now.Add(duration)
		server.FastForward(duration)
	}
	advance(20 * time.Minute)
	activeContext, _ := browserSessionTestExchange(cookie)
	if _, active, err := sessions.CurrentBrowserSession(activeContext); err != nil || !active {
		t.Fatalf("session before idle threshold = (active=%t, err=%v), want active", active, err)
	}
	advance(20 * time.Minute)
	activeContext, _ = browserSessionTestExchange(cookie)
	if _, active, err := sessions.CurrentBrowserSession(activeContext); err != nil || !active {
		t.Fatalf("session after idle refresh = (active=%t, err=%v), want active", active, err)
	}
	advance(31 * time.Minute)
	expiredContext, expiredResponse := browserSessionTestExchange(cookie)
	if _, active, err := sessions.CurrentBrowserSession(expiredContext); err != nil || active {
		t.Fatalf("idle-expired session = (active=%t, err=%v), want inactive", active, err)
	}
	if cookies := expiredResponse.Result().Cookies(); len(cookies) == 0 || cookies[0].MaxAge >= 0 {
		t.Fatalf("idle-expired session cookie was not cleared: %#v", cookies)
	}

	now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	server.SetTime(now)
	absoluteContext, absoluteResponse := browserSessionTestExchange(nil)
	if err := sessions.EstablishBrowserSession(absoluteContext, BrowserSession{
		Subject: account.ID, AuthVersion: account.AuthVersion,
		StartedAt: now, ExpiresAt: now.Add(6 * time.Hour),
	}); err != nil {
		t.Fatalf("EstablishBrowserSession() for absolute expiry: %v", err)
	}
	absoluteCookie := onlyBrowserSessionTestCookie(t, absoluteResponse)
	advance(2 * time.Hour)
	absoluteExpiredContext, absoluteExpiredResponse := browserSessionTestExchange(absoluteCookie)
	if _, active, err := sessions.CurrentBrowserSession(absoluteExpiredContext); err != nil || active {
		t.Fatalf("absolute-expired session = (active=%t, err=%v), want inactive", active, err)
	}
	if cookies := absoluteExpiredResponse.Result().Cookies(); len(cookies) == 0 || cookies[0].MaxAge >= 0 {
		t.Fatalf("absolute-expired session cookie was not cleared: %#v", cookies)
	}
}

func newRedisBrowserSessionTestHost(t *testing.T, config ServiceStoreConfig) (*miniredis.Miniredis, *redis.Client, *ServiceStore, *RedisBrowserSessionHost, Account) {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	_, store := newServiceStoreTest(t, config)
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "redis-session@example.test", "redis.session", false)
	sessions, err := NewRedisBrowserSessionHost(client, store, config)
	if err != nil {
		t.Fatalf("NewRedisBrowserSessionHost(): %v", err)
	}
	return server, client, store, sessions, account
}

func browserSessionTestExchange(cookie *http.Cookie) (context.Context, *httptest.ResponseRecorder) {
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://auth.example.test/", http.NoBody)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	return WithHTTPExchange(request.Context(), request, response), response
}

func onlyBrowserSessionTestCookie(t *testing.T, response *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("session cookie count = %d, want 1: %#v", len(cookies), cookies)
	}
	return cookies[0]
}
