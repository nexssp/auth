package fail2ban

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"
	"github.com/redis/go-redis/v9"
)

const (
	// go-redis preserves Redis PTTL's -1/-2 sentinels as raw nanosecond durations.
	redisPTTLNoExpiry = time.Duration(-1)
	redisPTTLMissing  = time.Duration(-2)
)

// Protector prevents brute-force attacks.
type Protector interface {
	Check(ctx context.Context, key string) error
	RecordFailure(ctx context.Context, key string)
	RecordSuccess(ctx context.Context, key string)
}

// CheckedProtector is an optional capability for backends that can report
// persistence failures while recording brute-force outcomes.
type CheckedProtector interface {
	RecordFailureChecked(ctx context.Context, key string) error
	RecordSuccessChecked(ctx context.Context, key string) error
}

// Fail2Ban middleware.
func Fail2Ban[Req, Res any](p Protector, keyFn func(ctx context.Context, req Req) string) action.Middleware[Req, Res] {
	return func(next action.Fn[Req, Res]) action.Fn[Req, Res] {
		return func(ctx context.Context, req Req) (Res, error) {
			var zero Res
			key := keyFn(ctx, req)
			if key == "" {
				key = xctx.ClientIPFrom(ctx)
			}
			if err := p.Check(ctx, key); err != nil {
				return zero, err
			}
			res, err := next(ctx, req)
			if err != nil && xerr.KindFrom(err) == xerr.KindUnauthorized {
				if checked, ok := p.(CheckedProtector); ok {
					if recordErr := checked.RecordFailureChecked(context.WithoutCancel(ctx), key); recordErr != nil {
						return zero, xerr.Unavailable("Brute-force protection is temporarily unavailable.", recordErr)
					}
				} else {
					p.RecordFailure(context.WithoutCancel(ctx), key)
				}
			} else if err == nil {
				if checked, ok := p.(CheckedProtector); ok {
					if recordErr := checked.RecordSuccessChecked(context.WithoutCancel(ctx), key); recordErr != nil {
						slog.ErrorContext(ctx, "brute-force state cleanup failed")
					}
				} else {
					p.RecordSuccess(context.WithoutCancel(ctx), key)
				}
			}
			return res, err
		}
	}
}

// ── Redis Implementation (For Clusters) ──────────────────────────────────────

type RedisProtector struct {
	client              *redis.Client
	prefix              string
	maxFails            int
	window              time.Duration
	lockout             time.Duration
	recordFailureScript *redis.Script
}

func NewRedisProtector(client *redis.Client, prefix string, maxFails int, window, lockout time.Duration) Protector {
	if prefix == "" {
		prefix = "auth:f2b"
	}
	if maxFails < 1 {
		maxFails = 1
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	if lockout <= 0 {
		lockout = 15 * time.Minute
	}
	return &RedisProtector{
		client: client, prefix: prefix, maxFails: maxFails, window: window, lockout: lockout,
		recordFailureScript: redis.NewScript(`
			local count = redis.call('INCR', KEYS[1])
			if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
			if count >= tonumber(ARGV[2]) then
				redis.call('SET', KEYS[2], '1', 'PX', ARGV[3])
				redis.call('DEL', KEYS[1])
			end
			return count
		`),
	}
}

func (r *RedisProtector) Check(ctx context.Context, key string) error {
	if r == nil || r.client == nil {
		return xerr.Unavailable("Brute-force protection is temporarily unavailable.", errors.New("redis client is unavailable"))
	}
	lockKey := r.prefix + ":lock:" + key
	ttl, err := r.client.PTTL(ctx, lockKey).Result()
	if err != nil {
		return xerr.Unavailable("Brute-force protection is temporarily unavailable.", fmt.Errorf("check lockout state: %w", err))
	}
	return redisLockErrorFromPTTL(ttl)
}

func redisLockErrorFromPTTL(ttl time.Duration) error {
	switch {
	case ttl == redisPTTLMissing:
		return nil
	case ttl == redisPTTLNoExpiry || ttl == 0:
		return xerr.TooManyRequests("Too many failed attempts. IP is locked.")
	case ttl > 0:
		return xerr.TooManyRequests(fmt.Sprintf("Too many failed attempts. IP locked for %d minutes.", int(ttl.Minutes())+1))
	}
	return xerr.Unavailable("Brute-force protection is temporarily unavailable.", fmt.Errorf("unexpected Redis lock TTL: %s", ttl))
}

func (r *RedisProtector) RecordFailure(ctx context.Context, key string) {
	if err := r.RecordFailureChecked(ctx, key); err != nil {
		slog.ErrorContext(ctx, "failed to record brute-force failure in Redis", "error", err)
	}
}

func (r *RedisProtector) RecordFailureChecked(ctx context.Context, key string) error {
	if r == nil || r.client == nil {
		return errors.New("redis client is unavailable")
	}
	failKey := r.prefix + ":fail:" + key
	lockKey := r.prefix + ":lock:" + key
	_, err := r.recordFailureScript.Run(ctx, r.client, []string{failKey, lockKey}, max(1, r.window.Milliseconds()), r.maxFails, max(1, r.lockout.Milliseconds())).Result()
	if err != nil {
		return fmt.Errorf("record failed login in Redis: %w", err)
	}
	return nil
}

func (r *RedisProtector) RecordSuccess(ctx context.Context, key string) {
	if err := r.RecordSuccessChecked(ctx, key); err != nil {
		slog.ErrorContext(ctx, "failed to clear brute-force state in Redis", "error", err)
	}
}

func (r *RedisProtector) RecordSuccessChecked(ctx context.Context, key string) error {
	if r == nil || r.client == nil {
		return errors.New("redis client is unavailable")
	}
	_, err := r.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		pipe.Del(ctx, r.prefix+":fail:"+key, r.prefix+":lock:"+key)
		return nil
	})
	if err != nil {
		return fmt.Errorf("clear login failures in Redis: %w", err)
	}
	return nil
}

// ── Memory Implementation (For Single-Node / Dev) ───────────────────────────

type memEntry struct {
	fails       int
	firstFail   time.Time
	lockedUntil time.Time
}

type MemoryProtector struct {
	mu         sync.RWMutex
	entries    map[string]*memEntry
	overflow   *memEntry
	maxEntries int
	maxFails   int
	window     time.Duration
	lockout    time.Duration
}

func NewMemoryProtector(maxFails int, window, lockout time.Duration) Protector {
	return NewMemoryProtectorWithMaxEntries(maxFails, window, lockout, 1<<16)
}

// NewMemoryProtectorWithMaxEntries adds an explicit bound to per-caller state.
// Excess caller keys share one conservative overflow counter.
func NewMemoryProtectorWithMaxEntries(maxFails int, window, lockout time.Duration, maxEntries int) Protector {
	if maxFails < 1 {
		maxFails = 1
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	if lockout <= 0 {
		lockout = 15 * time.Minute
	}
	if maxEntries < 1 {
		maxEntries = 1
	}
	p := &MemoryProtector{
		entries:    make(map[string]*memEntry),
		maxEntries: maxEntries,
		maxFails:   maxFails,
		window:     window,
		lockout:    lockout,
	}
	go p.janitor()
	return p
}

func (m *MemoryProtector) Check(_ context.Context, key string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	if e, ok := m.entries[key]; ok {
		if now.Before(e.lockedUntil) {
			mins := int(time.Until(e.lockedUntil).Minutes()) + 1
			return xerr.TooManyRequests(fmt.Sprintf("Too many failed attempts. IP locked for %d minutes.", mins))
		}
		return nil
	}
	if m.overflow != nil && now.Before(m.overflow.lockedUntil) {
		mins := int(time.Until(m.overflow.lockedUntil).Minutes()) + 1
		return xerr.TooManyRequests(fmt.Sprintf("Too many failed attempts. IP locked for %d minutes.", mins))
	}
	return nil
}

func (m *MemoryProtector) RecordFailure(_ context.Context, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	e, ok := m.entries[key]
	if !ok {
		if len(m.entries) >= m.maxEntries {
			if m.overflow == nil {
				m.overflow = &memEntry{}
			}
			e = m.overflow
		} else {
			e = &memEntry{}
			m.entries[key] = e
		}
	}
	if now.Before(e.lockedUntil) {
		return
	}
	if e.firstFail.IsZero() || now.After(e.firstFail.Add(m.window)) {
		e.fails = 1
		e.firstFail = now
		e.lockedUntil = time.Time{}
		if e.fails >= m.maxFails {
			e.lockedUntil = now.Add(m.lockout)
			e.fails = 0
		}
		return
	}

	e.fails++
	if e.fails >= m.maxFails {
		e.lockedUntil = now.Add(m.lockout)
		e.fails = 0 // Reset failures because they are now locked
	}
}

func (m *MemoryProtector) RecordSuccess(_ context.Context, key string) {
	m.mu.Lock()
	delete(m.entries, key)
	m.mu.Unlock()
}

func (m *MemoryProtector) janitor() {
	ticker := time.NewTicker(m.window)
	for range ticker.C {
		now := time.Now()
		m.mu.Lock()
		for k, e := range m.entries {
			if now.After(e.lockedUntil) && now.After(e.firstFail.Add(m.window)) {
				delete(m.entries, k)
			}
		}
		if m.overflow != nil && now.After(m.overflow.lockedUntil) && now.After(m.overflow.firstFail.Add(m.window)) {
			m.overflow = nil
		}
		m.mu.Unlock()
	}
}
