package auth

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// Generated with PHP 8.3 password_hash("nexss-php-bcrypt-fixture", PASSWORD_DEFAULT).
const phpBcryptFixture = "$2y$10$RxbO7Z7a7oO6SGNPxh5RIepIDqB.DZ5C120FRsbSWxwEvmtFHX3M6"

func TestVerifyPasswordAcceptsExistingPHPBcryptHash(t *testing.T) {
	if err := VerifyPassword("nexss-php-bcrypt-fixture", phpBcryptFixture); err != nil {
		t.Fatalf("VerifyPassword() rejected PHP $2y$ hash: %v", err)
	}

	legacyPrefix := "$2a$" + strings.TrimPrefix(phpBcryptFixture, "$2y$")
	if err := VerifyPassword("nexss-php-bcrypt-fixture", legacyPrefix); err != nil {
		t.Fatalf("VerifyPassword() rejected compatible $2a$ hash: %v", err)
	}
}

func TestHashPasswordUsesBoundedWorkFactor(t *testing.T) {
	hash, err := HashPassword("a test password long enough")
	if err != nil {
		t.Fatal(err)
	}
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost != maxAcceptedBcryptCost {
		t.Fatalf("generated bcrypt cost = %d, err=%v; want %d", cost, err, maxAcceptedBcryptCost)
	}
}

func TestVerifyPasswordReportsMismatchAndUnsupportedHash(t *testing.T) {
	if err := VerifyPassword("wrong password", phpBcryptFixture); !errors.Is(err, ErrPasswordMismatch) {
		t.Fatalf("VerifyPassword() error = %v, want ErrPasswordMismatch", err)
	}
	if err := VerifyPassword("password", "$argon2id$v=19$m=65536,t=3,p=1$not-a-hash"); !errors.Is(err, ErrUnsupportedPasswordHash) {
		t.Fatalf("VerifyPassword() error = %v, want ErrUnsupportedPasswordHash", err)
	}
}

func TestVerifyPasswordRejectsMalformedBcryptHash(t *testing.T) {
	if err := VerifyPassword("password", "$2y$10$short"); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("VerifyPassword() error = %v, want ErrInvalidPasswordHash", err)
	}
}

func TestVerifyPasswordRejectsInvalidBcryptSaltAlphabet(t *testing.T) {
	malformedSalt := phpBcryptFixture[:7] + "!" + phpBcryptFixture[8:]
	if cost, err := bcrypt.Cost([]byte(malformedSalt)); err != nil || cost != 10 {
		t.Fatalf("bcrypt.Cost(malformed salt) = (%d, %v), want parser to accept cost 10", cost, err)
	}
	if err := VerifyPassword("password", malformedSalt); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("VerifyPassword() error = %v, want ErrInvalidPasswordHash", err)
	}
}

func TestValidateBcryptHashRejectsExcessiveCost(t *testing.T) {
	tooExpensive := strings.Replace(phpBcryptFixture, "$2y$10$", "$2y$31$", 1)
	if err := validateBcryptHash(tooExpensive); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("validateBcryptHash() error = %v, want ErrInvalidPasswordHash", err)
	}

	upperSupported := strings.Replace(phpBcryptFixture, "$2y$10$", "$2y$12$", 1)
	if err := validateBcryptHash(upperSupported); err != nil {
		t.Fatalf("validateBcryptHash() rejected maximum supported cost: %v", err)
	}
	tooExpensiveForCap := strings.Replace(phpBcryptFixture, "$2y$10$", "$2y$13$", 1)
	if err := validateBcryptHash(tooExpensiveForCap); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("validateBcryptHash() error = %v, want ErrInvalidPasswordHash above the cap", err)
	}
}

func TestDummyBcryptHashUsesValidMaximumCost(t *testing.T) {
	cost, err := bcrypt.Cost([]byte(dummyBcryptHash))
	if err != nil || cost != maxAcceptedBcryptCost {
		t.Fatalf("dummy bcrypt cost = %d, err=%v; want valid cost %d", cost, err, maxAcceptedBcryptCost)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte("nexss-auth-dummy-account-work-only")); err != nil {
		t.Fatalf("dummy bcrypt fixture is not valid: %v", err)
	}
}
