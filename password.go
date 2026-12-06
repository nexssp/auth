package auth

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

const (
	maxAcceptedBcryptCost = 12
	dummyBcryptHash       = "$2a$12$Q9k9BTu42pCn6BG7g04hlusoueEyr11vJotzsGT6fPYC/T7bcYaXy"
)

var (
	// ErrPasswordMismatch means the supplied password does not match the stored hash.
	ErrPasswordMismatch = errors.New("password does not match")
	// ErrUnsupportedPasswordHash means the stored hash algorithm is not supported here.
	ErrUnsupportedPasswordHash = errors.New("unsupported password hash")
	// ErrInvalidPasswordHash means a supported bcrypt hash is malformed or exceeds the accepted cost.
	ErrInvalidPasswordHash = errors.New("invalid password hash")
)

// HashPassword creates a bcrypt hash at the package's bounded work ceiling.
// Length and account policy belong to the caller.
func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), maxAcceptedBcryptCost)
	if err != nil {
		return "", fmt.Errorf("generate bcrypt hash: %w", err)
	}
	return string(hash), nil
}

// VerifyPassword compares a candidate against a supported bcrypt hash. It accepts
// $2y$ and $2a$ encodings, and does not create hashes or apply account policy.
func VerifyPassword(password, encodedHash string) error {
	if err := validateBcryptHash(encodedHash); err != nil {
		burnPasswordVerification(password)
		return err
	}

	cost, err := bcrypt.Cost([]byte(encodedHash))
	if err != nil {
		burnPasswordVerification(password)
		return fmt.Errorf("%w: %w", ErrInvalidPasswordHash, err)
	}
	comparisons := 1 << (maxAcceptedBcryptCost - cost)
	encoded := []byte(encodedHash)
	candidate := []byte(password)
	err = bcrypt.CompareHashAndPassword(encoded, candidate)
	for i := 1; i < comparisons; i++ {
		// Repeat the same comparison to bring lower-cost stored hashes up to the
		// maximum accepted work factor. This keeps account lookup outcomes from
		// exposing the stored bcrypt cost while bounding every path at cost 12.
		//nolint:errcheck // A mismatch is expected; only the bcrypt work is required.
		_ = bcrypt.CompareHashAndPassword(encoded, candidate)
	}
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return ErrPasswordMismatch
	}
	if err != nil {
		return fmt.Errorf("compare bcrypt hash: %w", err)
	}
	return nil
}

func validateBcryptHash(encodedHash string) error {
	if !strings.HasPrefix(encodedHash, "$2y$") && !strings.HasPrefix(encodedHash, "$2a$") {
		return ErrUnsupportedPasswordHash
	}
	if len(encodedHash) != 60 {
		return ErrInvalidPasswordHash
	}
	cost, err := bcrypt.Cost([]byte(encodedHash))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPasswordHash, err)
	}
	const bcryptAlphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for index := 7; index < len(encodedHash); index++ {
		if strings.IndexByte(bcryptAlphabet, encodedHash[index]) < 0 {
			return ErrInvalidPasswordHash
		}
	}
	if cost > maxAcceptedBcryptCost {
		return fmt.Errorf("%w: bcrypt cost %d exceeds supported maximum %d", ErrInvalidPasswordHash, cost, maxAcceptedBcryptCost)
	}
	return nil
}

// burnPasswordVerification performs cost-12 bcrypt work for a missing account.
// The result is never treated as a credential.
func burnPasswordVerification(password string) {
	//nolint:errcheck // A mismatch is expected; only the bcrypt work is required.
	_ = bcrypt.CompareHashAndPassword([]byte(dummyBcryptHash), []byte(password))
}
