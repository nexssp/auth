package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type storeWithoutAtomicVerificationConsume struct{ Store }

func TestEmailMFACodeCanBeConsumedOnlyOnce(t *testing.T) {
	store := NewMemoryStore()
	user := &User{ID: "account-1", Email: "mfa@example.test"}
	const code = "123456"
	pepper := []byte("0123456789abcdef0123456789abcdef")
	dbToken, err := emailMFAVerifierToken(pepper, user.ID, code)
	if err != nil {
		t.Fatal(err)
	}
	if dbToken == user.ID+":"+code {
		t.Fatal("low-entropy MFA code is still represented as a directly guessable token")
	}
	if err := store.CreateVerificationToken(context.Background(), user.ID, dbToken, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	provider, err := NewEmailMFAProviderWithPepper(store, nil, pepper)
	if err != nil {
		t.Fatal(err)
	}

	const attempts = 24
	start := make(chan struct{})
	results := make(chan error, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Go(func() {
			<-start
			results <- provider.Verify(context.Background(), user, code)
		})
	}
	close(start)
	wg.Wait()
	close(results)

	winners := 0
	for err := range results {
		if err == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("successful verifications = %d, want exactly 1", winners)
	}
}

func TestEmailMFAFailsClosedWithoutAtomicStoreCapability(t *testing.T) {
	store := NewMemoryStore()
	user := &User{ID: "account-2", Email: "mfa@example.test"}
	const code = "654321"
	pepper := []byte("fedcba9876543210fedcba9876543210")
	dbToken, err := emailMFAVerifierToken(pepper, user.ID, code)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVerificationToken(context.Background(), user.ID, dbToken, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	provider, err := NewEmailMFAProviderWithPepper(storeWithoutAtomicVerificationConsume{Store: store}, nil, pepper)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Verify(context.Background(), user, code); err == nil {
		t.Fatal("email MFA accepted a code without atomic consumption support")
	}
}

func TestEmailMFAPepperMustBeAtLeast32Bytes(t *testing.T) {
	if _, err := NewEmailMFAProviderWithPepper(NewMemoryStore(), nil, []byte("too-short")); !errors.Is(err, ErrInvalidMFAPepper) {
		t.Fatalf("short pepper error = %v, want ErrInvalidMFAPepper", err)
	}
}
