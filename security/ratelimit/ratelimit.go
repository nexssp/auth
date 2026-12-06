package ratelimit

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/nexssp/kernel/action"
	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
)

// Limiter is an alias for Kernel's action.RateLimiter contract.
type Limiter = action.RateLimiter

// ── In-memory limiter (token bucket per key) ─────────────────────────────────

const defaultMaxMemoryKeys = 1 << 16

type memoryBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type memoryLimiter struct {
	mu        sync.Mutex
	m         map[string]memoryBucket
	rps       rate.Limit
	burst     int
	maxKeys   int
	idleTTL   time.Duration
	lastPrune time.Time
	overflow  *rate.Limiter
}

// NewMemoryLimiter creates a bounded per-key token bucket limiter for one node.
// Once its key table is full, new keys share a conservative overflow bucket
// rather than allocating unbounded process memory.
func NewMemoryLimiter(rps float64, burst int) Limiter {
	return NewMemoryLimiterWithMaxKeys(rps, burst, defaultMaxMemoryKeys)
}

// NewMemoryLimiterWithMaxKeys is NewMemoryLimiter with an explicit key-table
// bound. A non-positive bound is treated as one key.
func NewMemoryLimiterWithMaxKeys(rps float64, burst, maxKeys int) Limiter {
	if math.IsNaN(rps) || math.IsInf(rps, 0) || rps < 0 {
		rps = 0
	}
	if burst < 0 {
		burst = 0
	}
	if maxKeys < 1 {
		maxKeys = 1
	}
	var idleTTL time.Duration
	if rps > 0 && burst > 0 {
		seconds := float64(burst) / rps
		maxSeconds := float64(math.MaxInt64) / float64(time.Second)
		if seconds < maxSeconds-1 {
			idleTTL = time.Duration(seconds*float64(time.Second)) + time.Second
		}
	}
	return &memoryLimiter{
		m:        make(map[string]memoryBucket),
		rps:      rate.Limit(rps),
		burst:    burst,
		maxKeys:  maxKeys,
		idleTTL:  idleTTL,
		overflow: rate.NewLimiter(rate.Limit(rps), burst),
	}
}

func (l *memoryLimiter) Allow(_ context.Context, key string) (bool, error) {
	if key == "" {
		key = "global"
	}
	l.mu.Lock()
	now := time.Now()
	bucket, ok := l.m[key]
	if !ok {
		if len(l.m) >= l.maxKeys {
			l.pruneIdle(now)
		}
		if len(l.m) >= l.maxKeys {
			limiter := l.overflow
			l.mu.Unlock()
			return limiter.Allow(), nil
		}
		bucket = memoryBucket{limiter: rate.NewLimiter(l.rps, l.burst), lastSeen: now}
		l.m[key] = bucket
	} else {
		bucket.lastSeen = now
		l.m[key] = bucket
	}
	l.mu.Unlock()
	return bucket.limiter.Allow(), nil
}

func (l *memoryLimiter) pruneIdle(now time.Time) {
	if l.idleTTL <= 0 || now.Sub(l.lastPrune) < time.Minute {
		return
	}
	l.lastPrune = now
	for key, bucket := range l.m {
		if now.Sub(bucket.lastSeen) >= l.idleTTL {
			delete(l.m, key)
		}
	}
}

type redisLimiter struct {
	client *redis.Client
	script *redis.Script
	rps    float64
	burst  int
	prefix string // Prevents collisions between different containers/services
}

// NewRedisLimiter creates a distributed limiter with a prefix for isolation.
func NewRedisLimiter(client *redis.Client, rps float64, burst int, prefix string) Limiter {
	// Lua script uses the prefix-safe key
	script := redis.NewScript(`
		local key = KEYS[1]
		local rps = tonumber(ARGV[1])
		local burst = tonumber(ARGV[2])
		local now = tonumber(ARGV[3])

		local data = redis.call('HMGET', key, 'tokens', 'last_refill')
		local tokens = tonumber(data[1]) or burst
		local last_refill = tonumber(data[2]) or now

		local elapsed = math.max(0, now - last_refill)
		local new_tokens = math.min(burst, tokens + elapsed * rps)

		if new_tokens >= 1 then
			redis.call('HMSET', key, 'tokens', new_tokens - 1, 'last_refill', now)
			redis.call('EXPIRE', key, math.ceil(burst / rps) + 1)
			return 1
		end
		return 0
	`)
	return &redisLimiter{
		client: client,
		script: script,
		rps:    rps,
		burst:  burst,
		prefix: prefix,
	}
}

func (l *redisLimiter) Allow(ctx context.Context, key string) (bool, error) {
	if key == "" {
		key = "global"
	}
	// Why: Namespacing ensures isolation in shared Redis environments
	fullKey := fmt.Sprintf("%s:rl:%s", l.prefix, key)

	now := float64(time.Now().UnixNano()) / 1e9
	res, err := l.script.Run(ctx, l.client, []string{fullKey}, l.rps, l.burst, now).Int()
	if err != nil {
		return false, fmt.Errorf("redis ratelimit execution: %w", err)
	}
	return res == 1, nil
}
