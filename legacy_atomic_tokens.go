package auth

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrInvalidRefreshToken is returned when a refresh-token record is missing,
	// expired, revoked, or already rotated.
	ErrInvalidRefreshToken = errors.New("auth: invalid or expired refresh token")
	// ErrInvalidResetToken is returned when a reset token is missing, expired,
	// revoked, or already consumed.
	ErrInvalidResetToken = errors.New("auth: invalid or expired password-reset token")
)

// RefreshTokenRotator atomically consumes an existing refresh token and stores
// its replacement. Implementations must guarantee that at most one concurrent
// caller can rotate a given token.
type RefreshTokenRotator interface {
	RotateRefreshToken(ctx context.Context, oldTokenID, newTokenID string, expiry time.Time) (userID string, err error)
}

// PasswordResetTokenConsumer validates and consumes the reset token, then calls
// hashPassword inside the same atomic operation before changing the password and
// revoking every refresh token. Implementations must roll back all changes if
// hashing or any part of the operation fails.
type PasswordResetTokenConsumer interface {
	ResetPasswordWithToken(ctx context.Context, token string, hashPassword func() ([]byte, error), updatedAt time.Time) error
}

// EmailVerificationTokenConsumer atomically consumes a verification token,
// verifies the account, and revokes all existing refresh tokens for it.
type EmailVerificationTokenConsumer interface {
	ConfirmEmailWithToken(ctx context.Context, token string, updatedAt time.Time) (*User, error)
}
