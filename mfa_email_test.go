package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"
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

type modernMFATestEmailSender struct {
	messages []AuthEmail
	err      error
}

func (sender *modernMFATestEmailSender) SendAuthEmail(_ context.Context, message AuthEmail) error {
	sender.messages = append(sender.messages, message)
	return sender.err
}

func TestEmailCodeMFAProviderRequiresVerifiedEmailAndLimitsAttempts(t *testing.T) {
	ctx := context.Background()
	_, store := newServiceStoreTest(t, defaultServiceStoreTestConfig())
	migrateServiceStoreTest(t, store)
	account := createServiceStoreTestAccount(t, store, "mfa@example.test", "mfa.user", false)
	sender := &modernMFATestEmailSender{}
	pepper := []byte(strings.Repeat("m", 32))
	provider, err := NewEmailCodeMFAProvider(store.EmailMFAChallenges(), sender, pepper)
	if err != nil {
		t.Fatalf("NewEmailCodeMFAProvider(): %v", err)
	}
	now := time.Date(2026, 12, 11, 20, 0, 0, 0, time.UTC)
	provider.now = func() time.Time { return now }

	if _, err := provider.Challenge(ctx, account); !errors.Is(err, ErrEmailNotVerified) {
		t.Fatalf("Challenge() for unverified address error = %v, want ErrEmailNotVerified", err)
	}
	if len(sender.messages) != 0 {
		t.Fatal("provider sent a login code to an unverified address")
	}
	if err := store.MarkEmailVerified(ctx, account.ID); err != nil {
		t.Fatalf("MarkEmailVerified(): %v", err)
	}
	account, err = store.FindByID(ctx, account.ID)
	if err != nil {
		t.Fatal(err)
	}

	challenge, err := provider.Challenge(ctx, account)
	if err != nil {
		t.Fatalf("Challenge(): %v", err)
	}
	if challenge.Method != "email" || challenge.Token == "" || challenge.Hint != "m***@example.test" {
		t.Fatalf("challenge = %#v", challenge)
	}
	message := sender.messages[len(sender.messages)-1]
	if message.Kind != EmailLoginCode || message.To != account.Email || len(message.Code) != 6 || strings.Trim(message.Code, "0123456789") != "" {
		t.Fatalf("login-code email = %#v", message)
	}
	if !message.ExpiresAt.Equal(now.Add(emailMFACodeTTL)) {
		t.Fatalf("code expiry = %s, want %s", message.ExpiresAt, now.Add(emailMFACodeTTL))
	}
	var persisted serviceStoreEmailMFAChallenge
	if err := store.query(ctx).Where("digest = ?", TokenDigest(challenge.Token)).Take(&persisted).Error; err != nil {
		t.Fatalf("load persisted challenge: %v", err)
	}
	if persisted.Verifier == message.Code || persisted.Verifier != emailMFACodeVerifier(pepper, challenge.Token, message.Code) {
		t.Fatal("challenge did not persist only the keyed code verifier")
	}

	for attempt := 1; attempt <= emailMFACodeMaxAttempts; attempt++ {
		if _, err := provider.Verify(ctx, challenge.Token, "malformed"); !errors.Is(err, ErrInvalidSecondFactor) {
			t.Fatalf("malformed attempt %d error = %v, want ErrInvalidSecondFactor", attempt, err)
		}
	}
	if err := store.query(ctx).Where("digest = ?", TokenDigest(challenge.Token)).Take(&persisted).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("challenge persisted after maximum failed attempts: err=%v row=%#v", err, persisted)
	}

	challenge, err = provider.Challenge(ctx, account)
	if err != nil {
		t.Fatalf("new Challenge(): %v", err)
	}
	message = sender.messages[len(sender.messages)-1]
	proof, err := provider.Verify(ctx, challenge.Token, message.Code)
	if err != nil {
		t.Fatalf("Verify(correct code): %v", err)
	}
	if proof.Subject != account.ID || proof.AuthVersion != account.AuthVersion {
		t.Fatalf("verified proof = %#v", proof)
	}
	if _, err := provider.Verify(ctx, challenge.Token, message.Code); !errors.Is(err, ErrInvalidSecondFactor) {
		t.Fatalf("replayed code error = %v, want ErrInvalidSecondFactor", err)
	}
}
