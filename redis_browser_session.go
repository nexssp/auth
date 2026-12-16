package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

const redisBrowserSessionKeyPrefix = "auth:browser-session:"

const establishRedisBrowserSessionScript = `
local expires_at = tonumber(ARGV[4])
local now = tonumber(ARGV[5])
local idle_ms = tonumber(ARGV[6])
if not expires_at or not now or not idle_ms or idle_ms <= 0 or expires_at <= now then
  return redis.error_reply("invalid browser-session expiry")
end
if KEYS[2] == "" then
  return redis.error_reply("missing browser-session key")
end
if redis.call("EXISTS", KEYS[2]) ~= 0 then
  return redis.error_reply("browser-session key collision")
end
if KEYS[1] ~= "" then
  redis.call("DEL", KEYS[1])
end
redis.call("HSET", KEYS[2],
  "subject", ARGV[1],
  "auth_version", ARGV[2],
  "started_at_ms", ARGV[3],
  "expires_at_ms", ARGV[4],
  "last_seen_at_ms", ARGV[5])
redis.call("PEXPIREAT", KEYS[2], math.min(expires_at, now + idle_ms))
return 1
`

const currentRedisBrowserSessionScript = `
local values = redis.call("HMGET", KEYS[1], "subject", "auth_version", "started_at_ms", "expires_at_ms", "last_seen_at_ms")
if not values[1] then
  return {0}
end
local now = tonumber(ARGV[1])
local idle_ms = tonumber(ARGV[2])
local started_at = tonumber(values[3])
local expires_at = tonumber(values[4])
local last_seen_at = tonumber(values[5])
if not now or not idle_ms or idle_ms <= 0 or not values[2] or not started_at or not expires_at or not last_seen_at then
  redis.call("DEL", KEYS[1])
  return {2}
end
if started_at > now then
  redis.call("DEL", KEYS[1])
  return {2}
end
if expires_at <= now or last_seen_at + idle_ms <= now then
  redis.call("DEL", KEYS[1])
  return {1}
end
local refreshed_at = math.max(now, last_seen_at)
redis.call("HSET", KEYS[1], "last_seen_at_ms", refreshed_at)
redis.call("PEXPIREAT", KEYS[1], math.min(expires_at, refreshed_at + idle_ms))
return {3, values[1], values[2], values[3], values[4]}
`

// RedisBrowserSessionHost stores opaque browser-session records in Redis while
// checking AuthVersion against the host's authoritative account store.
type RedisBrowserSessionHost struct {
	client   *redis.Client
	accounts AccountStore
	config   ServiceStoreConfig
}

// NewRedisBrowserSessionHost creates a BrowserSessionHost backed by Redis. The
// existing ServiceStoreConfig supplies the cookie and lifetime policy so Redis
// and PostgreSQL session adapters enforce the same browser-cookie rules.
func NewRedisBrowserSessionHost(client *redis.Client, accounts AccountStore, config ServiceStoreConfig) (*RedisBrowserSessionHost, error) {
	if client == nil {
		return nil, errors.New("auth: Redis browser sessions require a Redis client")
	}
	if accounts == nil {
		return nil, errors.New("auth: Redis browser sessions require an account store")
	}
	if err := configureBrowserSessionConfig(&config); err != nil {
		return nil, err
	}
	if config.SessionAbsoluteLife < time.Millisecond || config.SessionIdleLife < time.Millisecond {
		return nil, errors.New("auth: Redis browser-session lifetimes must be at least one millisecond")
	}
	return &RedisBrowserSessionHost{client: client, accounts: accounts, config: config}, nil
}

func (host *RedisBrowserSessionHost) EstablishBrowserSession(ctx context.Context, session BrowserSession) error {
	if host == nil || host.client == nil || host.accounts == nil {
		return errors.New("auth: Redis browser-session host is not configured")
	}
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
	now := host.config.Now()
	started := session.StartedAt
	if started.IsZero() {
		started = now
	}
	if started.After(now) || !session.ExpiresAt.After(now) {
		return ErrInvalidInput
	}
	absoluteExpiry := started.Add(host.config.SessionAbsoluteLife)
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
	if len(digest) != 64 {
		return errors.New("auth: invalid generated browser session digest")
	}
	oldKey := ""
	if oldCookie, found := serviceStoreRequestCookie(exchange.Request, host.config.SessionCookieName); found && oldCookie.Value != "" {
		oldKey = redisBrowserSessionKey(TokenDigest(oldCookie.Value))
	}
	newKey := redisBrowserSessionKey(digest)
	err = host.client.Eval(ctx, establishRedisBrowserSessionScript, []string{oldKey, newKey},
		session.Subject,
		strconv.FormatUint(session.AuthVersion, 10),
		strconv.FormatInt(started.UnixMilli(), 10),
		strconv.FormatInt(expires.UnixMilli(), 10),
		strconv.FormatInt(now.UnixMilli(), 10),
		strconv.FormatInt(host.config.SessionIdleLife.Milliseconds(), 10),
	).Err()
	if err != nil {
		return fmt.Errorf("auth: establish Redis browser session: %w", err)
	}
	http.SetCookie(exchange.Response, newBrowserSessionCookie(host.config.SessionCookieName, host.config.SessionCookieSecure, opaque.Value, expires, now))
	return nil
}

func (host *RedisBrowserSessionHost) CurrentBrowserSession(ctx context.Context) (BrowserSession, bool, error) {
	if host == nil || host.client == nil || host.accounts == nil {
		return BrowserSession{}, false, errors.New("auth: Redis browser-session host is not configured")
	}
	exchange, ok := HTTPExchangeFromContext(ctx)
	if !ok {
		return BrowserSession{}, false, errors.New("auth: browser session requires an active HTTP exchange")
	}
	if err := serviceStoreContextError(ctx); err != nil {
		return BrowserSession{}, false, err
	}
	cookie, found := serviceStoreRequestCookie(exchange.Request, host.config.SessionCookieName)
	if !found || cookie.Value == "" {
		return BrowserSession{}, false, nil
	}
	key := redisBrowserSessionKey(TokenDigest(cookie.Value))
	session, active, err := host.currentBrowserSessionRecord(ctx, exchange.Response, key)
	if err != nil || !active {
		return session, active, err
	}
	return host.currentBrowserSessionAccount(ctx, exchange.Response, key, session)
}

func (host *RedisBrowserSessionHost) currentBrowserSessionRecord(ctx context.Context, response http.ResponseWriter, key string) (BrowserSession, bool, error) {
	now := host.config.Now()
	result, err := host.client.Eval(ctx, currentRedisBrowserSessionScript, []string{key},
		strconv.FormatInt(now.UnixMilli(), 10),
		strconv.FormatInt(host.config.SessionIdleLife.Milliseconds(), 10),
	).Result()
	if err != nil {
		return BrowserSession{}, false, fmt.Errorf("auth: read Redis browser session: %w", err)
	}
	values, ok := result.([]any)
	if !ok || len(values) == 0 {
		return BrowserSession{}, false, errors.New("auth: Redis returned an invalid browser-session result")
	}
	status, err := redisBrowserSessionResultInt(values[0])
	if err != nil {
		return BrowserSession{}, false, fmt.Errorf("auth: parse Redis browser-session status: %w", err)
	}
	switch status {
	case 0, 1:
		host.clearSessionCookie(response)
		return BrowserSession{}, false, nil
	case 2:
		host.clearSessionCookie(response)
		return BrowserSession{}, false, errors.New("auth: invalid Redis browser-session record")
	case 3:
		if len(values) != 5 {
			return BrowserSession{}, false, errors.New("auth: Redis returned an incomplete browser-session record")
		}
	default:
		return BrowserSession{}, false, fmt.Errorf("auth: Redis returned unknown browser-session status %d", status)
	}
	session, err := redisBrowserSessionFromResult(values)
	if err != nil {
		return BrowserSession{}, false, err
	}
	return session, true, nil
}

func (host *RedisBrowserSessionHost) currentBrowserSessionAccount(ctx context.Context, response http.ResponseWriter, key string, session BrowserSession) (BrowserSession, bool, error) {
	account, err := host.accounts.FindByID(ctx, session.Subject)
	if err != nil {
		if !errors.Is(err, ErrAccountNotFound) {
			return BrowserSession{}, false, fmt.Errorf("auth: load Redis browser-session account: %w", err)
		}
		if deleteErr := host.client.Del(ctx, key).Err(); deleteErr != nil {
			return BrowserSession{}, false, fmt.Errorf("auth: delete Redis session for missing account: %w", deleteErr)
		}
		host.clearSessionCookie(response)
		return BrowserSession{}, false, nil
	}
	if account.AuthVersion != session.AuthVersion {
		if err := host.client.Del(ctx, key).Err(); err != nil {
			return BrowserSession{}, false, fmt.Errorf("auth: revoke stale Redis browser session: %w", err)
		}
		host.clearSessionCookie(response)
		return BrowserSession{}, false, nil
	}
	return session, true, nil
}

func (host *RedisBrowserSessionHost) EndBrowserSession(ctx context.Context) error {
	if host == nil || host.client == nil {
		return errors.New("auth: Redis browser-session host is not configured")
	}
	exchange, ok := HTTPExchangeFromContext(ctx)
	if !ok {
		return errors.New("auth: browser session requires an active HTTP exchange")
	}
	if err := serviceStoreContextError(ctx); err != nil {
		return err
	}
	if cookie, found := serviceStoreRequestCookie(exchange.Request, host.config.SessionCookieName); found && cookie.Value != "" {
		if err := host.client.Del(ctx, redisBrowserSessionKey(TokenDigest(cookie.Value))).Err(); err != nil {
			return fmt.Errorf("auth: end Redis browser session: %w", err)
		}
	}
	host.clearSessionCookie(exchange.Response)
	return nil
}

func (host *RedisBrowserSessionHost) clearSessionCookie(response http.ResponseWriter) {
	clearBrowserSessionCookie(response, host.config.SessionCookieName, host.config.SessionCookieSecure)
}

func redisBrowserSessionKey(digest string) string {
	return redisBrowserSessionKeyPrefix + digest
}

func redisBrowserSessionResultInt(value any) (int64, error) {
	text := redisBrowserSessionResultString(value)
	return strconv.ParseInt(text, 10, 64)
}

func redisBrowserSessionResultString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return fmt.Sprint(value)
	}
}

func redisBrowserSessionFromResult(values []any) (BrowserSession, error) {
	var session BrowserSession
	if len(values) != 5 {
		return session, errors.New("auth: Redis returned an incomplete browser-session record")
	}
	session.Subject = redisBrowserSessionResultString(values[1])
	authVersion, err := strconv.ParseUint(redisBrowserSessionResultString(values[2]), 10, 64)
	if err != nil {
		return BrowserSession{}, fmt.Errorf("auth: parse Redis browser-session AuthVersion: %w", err)
	}
	startedAt, err := strconv.ParseInt(redisBrowserSessionResultString(values[3]), 10, 64)
	if err != nil {
		return BrowserSession{}, fmt.Errorf("auth: parse Redis browser-session start time: %w", err)
	}
	expiresAt, err := strconv.ParseInt(redisBrowserSessionResultString(values[4]), 10, 64)
	if err != nil {
		return BrowserSession{}, fmt.Errorf("auth: parse Redis browser-session expiry: %w", err)
	}
	if session.Subject == "" || startedAt <= 0 || expiresAt <= startedAt {
		return BrowserSession{}, errors.New("auth: invalid Redis browser-session record")
	}
	session.AuthVersion = authVersion
	session.StartedAt = time.UnixMilli(startedAt).UTC()
	session.ExpiresAt = time.UnixMilli(expiresAt).UTC()
	return session, nil
}

var _ BrowserSessionHost = (*RedisBrowserSessionHost)(nil)
