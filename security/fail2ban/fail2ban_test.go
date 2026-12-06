package fail2ban_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/auth/security/fail2ban"
)

func TestFail2Ban_MemoryProtector(t *testing.T) {
	t.Parallel()

	// 2 failures allowed within 100ms window, 200ms lockout duration
	protector := fail2ban.NewMemoryProtector(2, 100*time.Millisecond, 200*time.Millisecond)

	act := action.New("login.attempt", func(_ context.Context, req string) (string, error) {
		if req == "invalid" {
			return "", xerr.Unauthorized("bad password")
		}
		return "logged_in", nil
	}).
		Use(fail2ban.Fail2Ban[string, string](protector, func(_ context.Context, _ string) string {
			return "user-ip-127.0.0.1"
		})).
		Build()

	ctx := context.Background()

	// Failure 1
	_, err := act.Do(ctx, "invalid")
	if xerr.KindFrom(err) != xerr.KindUnauthorized {
		t.Fatalf("expected Unauthorized, got %v", err)
	}

	// Failure 2 -> Triggers penalty box
	_, err = act.Do(ctx, "invalid")
	if xerr.KindFrom(err) != xerr.KindUnauthorized {
		t.Fatalf("expected Unauthorized, got %v", err)
	}

	// Attempt 3 (Even with valid credentials) -> Must be blocked immediately with TooManyRequests
	_, err = act.Do(ctx, "valid_pass")
	if xerr.KindFrom(err) != xerr.KindTooManyRequests {
		t.Fatalf("expected TooManyRequests (banned IP), got %v", err)
	}

	// Wait for lockout window to expire
	time.Sleep(250 * time.Millisecond)

	// Attempt 4 -> Should pass now
	res, err := act.Do(ctx, "valid_pass")
	if err != nil || res != "logged_in" {
		t.Fatalf("expected login to succeed after lockout expiry, got err: %v", err)
	}
}

func TestMemoryProtectorBoundsDistinctKeysAndFailsConservatively(t *testing.T) {
	protector := fail2ban.NewMemoryProtectorWithMaxEntries(1, time.Second, time.Second, 1)
	protector.RecordFailure(context.Background(), "stored-key")
	protector.RecordFailure(context.Background(), "overflow-key")
	protector.RecordSuccess(context.Background(), "overflow-key")
	if err := protector.Check(context.Background(), "unseen-key"); xerr.KindFrom(err) != xerr.KindTooManyRequests {
		t.Fatalf("overflow lockout error = %v, want TooManyRequests", err)
	}
}

func TestMemoryProtectorOverflowLockoutDoesNotBlockTrackedKeys(t *testing.T) {
	protector := fail2ban.NewMemoryProtectorWithMaxEntries(2, time.Minute, time.Minute, 1)
	ctx := context.Background()
	protector.RecordFailure(ctx, "tracked-key")
	protector.RecordFailure(ctx, "overflow-one")
	protector.RecordFailure(ctx, "overflow-two")

	if err := protector.Check(ctx, "tracked-key"); err != nil {
		t.Fatalf("overflow lockout blocked tracked key: %v", err)
	}
	if err := protector.Check(ctx, "another-overflow-key"); xerr.KindFrom(err) != xerr.KindTooManyRequests {
		t.Fatalf("overflow key lockout error = %v, want TooManyRequests", err)
	}
}

func TestMemoryProtectorDelayedFailureCannotClearActiveLockout(t *testing.T) {
	ctx := context.Background()
	const key = "delayed-login"
	window := time.Second
	protector := fail2ban.NewMemoryProtector(2, window, 5*window)
	windowStarted := time.Now()
	protector.RecordFailure(ctx, key)

	admitted := make(chan struct{})
	finishLogin := make(chan struct{})
	delayedLogin := action.New("login.delayed", func(context.Context, string) (string, error) {
		close(admitted)
		<-finishLogin
		return "", xerr.Unauthorized("bad password")
	}).Use(fail2ban.Fail2Ban[string, string](protector, func(context.Context, string) string {
		return key
	})).Build()
	done := make(chan error, 1)
	go func() {
		_, err := delayedLogin.Do(ctx, "slow attempt")
		done <- err
	}()
	<-admitted
	if time.Since(windowStarted) >= window {
		t.Fatal("delayed login was not admitted before the original failure window expired")
	}
	time.Sleep(time.Until(windowStarted.Add(window + 20*time.Millisecond)))

	protector.RecordFailure(ctx, key)
	newWindowStarted := time.Now()
	protector.RecordFailure(ctx, key)
	if err := protector.Check(ctx, key); xerr.KindFrom(err) != xerr.KindTooManyRequests {
		t.Fatalf("lockout was not active before delayed failure: %v", err)
	}
	time.Sleep(time.Until(newWindowStarted.Add(window + 20*time.Millisecond)))

	close(finishLogin)
	if err := <-done; xerr.KindFrom(err) != xerr.KindUnauthorized {
		t.Fatalf("delayed login error = %v, want Unauthorized", err)
	}
	if err := protector.Check(ctx, key); xerr.KindFrom(err) != xerr.KindTooManyRequests {
		t.Fatalf("delayed failure cleared active lockout: %v", err)
	}
}

func TestRedisProtectorFailsClosedWithoutBackend(t *testing.T) {
	protector := fail2ban.NewRedisProtector(nil, "test", 2, time.Minute, time.Minute)
	if err := protector.Check(context.Background(), "client"); err == nil {
		t.Fatal("Redis fail2ban Check succeeded without a client")
	}
	checked, ok := protector.(fail2ban.CheckedProtector)
	if !ok {
		t.Fatal("Redis protector does not expose checked recording methods")
	}
	if err := checked.RecordFailureChecked(context.Background(), "client"); err == nil {
		t.Fatal("Redis failure recording succeeded without a client")
	}
}

type checkedFailureProtector struct{ err error }

func (checkedFailureProtector) Check(context.Context, string) error   { return nil }
func (checkedFailureProtector) RecordFailure(context.Context, string) {}
func (checkedFailureProtector) RecordSuccess(context.Context, string) {}
func (protector checkedFailureProtector) RecordFailureChecked(context.Context, string) error {
	return protector.err
}
func (checkedFailureProtector) RecordSuccessChecked(context.Context, string) error { return nil }

func TestFail2BanRejectsFailedAttemptWhenRecordingFails(t *testing.T) {
	act := action.New("login.attempt", func(context.Context, string) (string, error) {
		return "", xerr.Unauthorized("bad password")
	}).Use(fail2ban.Fail2Ban[string, string](checkedFailureProtector{err: errors.New("backend offline")}, func(context.Context, string) string {
		return "client"
	})).Build()
	if _, err := act.Do(context.Background(), "invalid"); err == nil {
		t.Fatal("failed login was returned as an ordinary unauthorized result when fail2ban recording failed")
	}
}
