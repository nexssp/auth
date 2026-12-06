package fail2ban

import (
	"testing"
	"time"

	"github.com/nexssp/kernel/xerr"
)

func TestRedisLockErrorFromPTTL(t *testing.T) {
	for _, test := range []struct {
		name       string
		ttl        time.Duration
		wantKind   xerr.Kind
		wantNilErr bool
	}{
		{name: "key exists without expiry", ttl: redisPTTLNoExpiry, wantKind: xerr.KindTooManyRequests},
		{name: "key is absent", ttl: redisPTTLMissing, wantNilErr: true},
		{name: "positive lock TTL", ttl: time.Minute, wantKind: xerr.KindTooManyRequests},
		{name: "zero remaining TTL", ttl: 0, wantKind: xerr.KindTooManyRequests},
		{name: "unexpected negative TTL", ttl: time.Duration(-3), wantKind: xerr.KindUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := redisLockErrorFromPTTL(test.ttl)
			if test.wantNilErr {
				if err != nil {
					t.Fatalf("PTTL %s error = %v, want nil", test.ttl, err)
				}
				return
			}
			if err == nil || xerr.KindFrom(err) != test.wantKind {
				t.Fatalf("PTTL %s error = %v, want kind %q", test.ttl, err, test.wantKind)
			}
		})
	}
}
