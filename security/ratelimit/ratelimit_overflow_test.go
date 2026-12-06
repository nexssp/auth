package ratelimit

import (
	"math"
	"testing"
	"time"
)

func TestNewMemoryLimiterDoesNotOverflowIdleTTL(t *testing.T) {
	maxSeconds := float64(math.MaxInt64) / float64(time.Second)
	nearMaximumSeconds := maxSeconds - 0.5
	limiter, ok := NewMemoryLimiterWithMaxKeys(1/nearMaximumSeconds, 1, 1).(*memoryLimiter)
	if !ok {
		t.Fatal("NewMemoryLimiterWithMaxKeys returned an unexpected implementation")
	}
	if limiter.idleTTL < 0 {
		t.Fatalf("idle TTL = %s, want non-negative duration", limiter.idleTTL)
	}
}
