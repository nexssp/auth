package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nexssp/kernel/xerr"
)

// EmailMFAProvider to domyślna implementacja 2FA wysyłająca kod na e-mail.
type EmailMFAProvider struct {
	store   Store
	emailer Emailer
	pepper  []byte
}

var ErrInvalidMFAPepper = errors.New("auth: MFA pepper must contain at least 32 bytes")

const (
	emailField      = "email"
	templateTitle   = "Title"
	templateMessage = "Message"
	templateButton  = "ButtonText"
)

func NewEmailMFAProvider(store Store, emailer Emailer) *EmailMFAProvider {
	pepper, err := resolveEmailMFAPepper(nil)
	if err != nil {
		slog.Error("email MFA pepper configuration is invalid")
	}
	return &EmailMFAProvider{store: store, emailer: emailer, pepper: pepper}
}

// NewEmailMFAProviderWithPepper creates an email MFA provider using a stable
// deployment secret. Configure the same random 32-byte-or-longer pepper on all
// replicas; changing it invalidates outstanding codes.
func NewEmailMFAProviderWithPepper(store Store, emailer Emailer, pepper []byte) (*EmailMFAProvider, error) {
	if len(pepper) < 32 {
		return nil, ErrInvalidMFAPepper
	}
	return &EmailMFAProvider{store: store, emailer: emailer, pepper: append([]byte(nil), pepper...)}, nil
}

func resolveEmailMFAPepper(configured []byte) ([]byte, error) {
	if len(configured) == 0 {
		configured = []byte(os.Getenv("AUTH_MFA_PEPPER"))
	}
	if len(configured) > 0 {
		if len(configured) < 32 {
			return nil, ErrInvalidMFAPepper
		}
		return append([]byte(nil), configured...), nil
	}
	pepper := make([]byte, 32)
	if _, err := rand.Read(pepper); err != nil {
		return nil, fmt.Errorf("auth: generate process-local MFA pepper: %w", err)
	}
	return pepper, nil
}

func emailMFAVerifierToken(pepper []byte, userID, code string) (string, error) {
	if len(pepper) < 32 {
		return "", ErrInvalidMFAPepper
	}
	mac := hmac.New(sha256.New, pepper)
	if _, err := mac.Write([]byte("nexss/auth/email-mfa/v1\x00" + userID + "\x00" + code)); err != nil {
		return "", fmt.Errorf("auth: compute email MFA verifier token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func emailMFAPasswordFingerprint(passwordHash []byte) string {
	fingerprint := sha256.Sum256(passwordHash)
	return base64.RawURLEncoding.EncodeToString(fingerprint[:])
}

func (p *EmailMFAProvider) ID() string   { return emailField }
func (p *EmailMFAProvider) Name() string { return "Wiadomość E-mail" }
func (p *EmailMFAProvider) Type() string {
	return "code" // UI powinno wyrenderować 6-cyfrowy input
}

func (p *EmailMFAProvider) Challenge(ctx context.Context, user *User) (string, error) {
	if p == nil || p.store == nil || p.emailer == nil || user == nil {
		return "", xerr.Unavailable("Email MFA is not configured")
	}
	// 1. Generowanie 6 cyfr (kryptograficznie bezpieczne)
	upperBound := big.NewInt(1000000)
	n, err := rand.Int(rand.Reader, upperBound)
	if err != nil {
		return "", xerr.Internal("Błąd generowania kodu 2FA", err)
	}
	code := fmt.Sprintf("%06d", n.Int64())

	// HMAC prevents a database-only attacker from enumerating the six-digit code.
	dbToken, err := emailMFAVerifierToken(p.pepper, user.ID, code)
	if err != nil {
		return "", xerr.Unavailable("Email MFA secret is not configured", err)
	}
	exp := time.Now().Add(5 * time.Minute)
	if err := p.store.CreateVerificationToken(ctx, user.ID, dbToken, exp); err != nil {
		return "", xerr.Database("Błąd generowania sesji 2FA", err)
	}

	// 3. Wysyłka asynchroniczna
	if tmplMailer, ok := p.emailer.(interface {
		SendTemplate(context.Context, string, string, string, any) error
	}); ok {
		go func() {
			if err := tmplMailer.SendTemplate(context.WithoutCancel(ctx), user.Email, "Twój kod logowania", "auth", map[string]string{
				templateTitle:   "Logowanie 2FA",
				templateMessage: "Twój jednorazowy kod logowania to: " + code,
				templateButton:  code,
				"TTL":           "5 minut",
			}); err != nil {
				slog.ErrorContext(ctx, "MFA email delivery failed")
			}
		}()
	} else {
		go func() {
			if err := p.emailer.Send(context.WithoutCancel(ctx), user.Email, "Kod logowania", "Twój kod to: "+code); err != nil {
				slog.ErrorContext(ctx, "MFA email delivery failed")
			}
		}()
	}

	// Maskowanie maila dla bezpieczeństwa (j***e@example.com)
	return maskEmail(user.Email), nil
}

func (p *EmailMFAProvider) Verify(ctx context.Context, user *User, input string) error {
	if p == nil || p.store == nil || user == nil {
		return xerr.Unavailable("Email MFA is not configured")
	}
	dbToken, err := emailMFAVerifierToken(p.pepper, user.ID, input)
	if err != nil {
		return xerr.Unavailable("Email MFA secret is not configured", err)
	}
	if err := consumeVerificationToken(ctx, p.store, user.ID, dbToken); err != nil {
		if errors.Is(err, errAtomicVerificationTokenConsumptionUnavailable) {
			return xerr.Unavailable("Email MFA storage does not support atomic code consumption")
		}
		if errors.Is(err, ErrInvalidVerificationToken) {
			return xerr.Unauthorized("Nieprawidłowy lub wygasły kod.")
		}
		return xerr.Unavailable("Email MFA verification is unavailable")
	}
	return nil
}

func maskEmail(email string) string {
	local, domain, ok := strings.Cut(email, "@")
	if ok && local != "" && domain != "" {
		firstRune, _ := utf8.DecodeRuneInString(local)
		return string(firstRune) + "***@" + domain
	}
	if len(email) < 5 {
		return email
	}
	return email[0:1] + "***" + email[len(email)-4:]
}

const (
	emailMFACodeTTL         = 5 * time.Minute
	emailMFACodeMaxAttempts = 5
)

// EmailMFAChallengeStore persists one active, short-lived code challenge per
// account. Implementations must atomically count failed attempts and consume a
// successful challenge; only a keyed verifier, never the six-digit code, is stored.
type EmailMFAChallengeStore interface {
	CreateEmailMFAChallenge(ctx context.Context, digest, subject string, authVersion uint64, verifier string, expiresAt time.Time) error
	ConsumeEmailMFAChallenge(ctx context.Context, digest, verifier string, now time.Time, maxAttempts int) (subject string, authVersion uint64, err error)
	RevokeEmailMFAChallenge(ctx context.Context, digest string) error
}

// EmailCodeMFAProvider sends six-digit one-time codes through the host's email
// sender. Other delivery methods can implement SecondFactorProvider separately.
type EmailCodeMFAProvider struct {
	store  EmailMFAChallengeStore
	emails EmailSender
	pepper []byte
	now    func() time.Time
}

// NewEmailCodeMFAProvider creates the extensible Service-level email factor.
// Use the same random 32-byte-or-longer pepper on every application replica.
func NewEmailCodeMFAProvider(store EmailMFAChallengeStore, emails EmailSender, pepper []byte) (*EmailCodeMFAProvider, error) {
	if store == nil || emails == nil {
		return nil, ErrSecondFactorUnavailable
	}
	if len(pepper) < 32 {
		return nil, ErrInvalidMFAPepper
	}
	return &EmailCodeMFAProvider{store: store, emails: emails, pepper: append([]byte(nil), pepper...), now: time.Now}, nil
}

func (provider *EmailCodeMFAProvider) ID() string { return emailField }

func (provider *EmailCodeMFAProvider) Challenge(ctx context.Context, account Account) (SecondFactorChallenge, error) {
	if provider == nil || provider.store == nil || provider.emails == nil || len(provider.pepper) < 32 {
		return SecondFactorChallenge{}, ErrSecondFactorUnavailable
	}
	if account.ID == "" || account.Email == "" {
		return SecondFactorChallenge{}, ErrInvalidInput
	}
	if !account.EmailVerified {
		return SecondFactorChallenge{}, ErrEmailNotVerified
	}
	challenge, err := NewOpaqueToken()
	if err != nil {
		return SecondFactorChallenge{}, fmt.Errorf("auth: generate email MFA challenge: %w", err)
	}
	codeNumber, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return SecondFactorChallenge{}, fmt.Errorf("auth: generate email MFA code: %w", err)
	}
	code := fmt.Sprintf("%06d", codeNumber.Int64())
	expiresAt := provider.now().Add(emailMFACodeTTL)
	verifier := emailMFACodeVerifier(provider.pepper, challenge.Value, code)
	if err := provider.store.CreateEmailMFAChallenge(ctx, challenge.Digest, account.ID, account.AuthVersion, verifier, expiresAt); err != nil {
		return SecondFactorChallenge{}, fmt.Errorf("auth: store email MFA challenge: %w", err)
	}
	if err := provider.emails.SendAuthEmail(ctx, AuthEmail{
		Kind: EmailLoginCode, To: account.Email, Code: code, ExpiresAt: expiresAt,
	}); err != nil {
		revokeErr := provider.store.RevokeEmailMFAChallenge(ctx, challenge.Digest)
		return SecondFactorChallenge{}, errors.Join(fmt.Errorf("auth: send email MFA code: %w", err), revokeErr)
	}
	return SecondFactorChallenge{Token: challenge.Value, Method: provider.ID(), Hint: maskEmail(account.Email)}, nil
}

func (provider *EmailCodeMFAProvider) Verify(ctx context.Context, token, response string) (SecondFactorProof, error) {
	if provider == nil || provider.store == nil || len(provider.pepper) < 32 {
		return SecondFactorProof{}, ErrSecondFactorUnavailable
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != tokenEntropyBytes || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return SecondFactorProof{}, ErrInvalidSecondFactor
	}
	verifier := emailMFACodeVerifier(provider.pepper, token, response)
	subject, authVersion, err := provider.store.ConsumeEmailMFAChallenge(
		ctx, TokenDigest(token), verifier, provider.now(), emailMFACodeMaxAttempts,
	)
	if err != nil {
		return SecondFactorProof{}, err
	}
	return SecondFactorProof{Subject: subject, AuthVersion: authVersion}, nil
}

func emailMFACodeVerifier(pepper []byte, challengeToken, code string) string {
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte("nexss/auth/email-login-mfa/v1\x00" + challengeToken + "\x00" + code))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
