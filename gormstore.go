package auth

import (
	"bytes"
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

const (
	actionTokenTypeVerify = "verify"
	actionTokenTypeReset  = "reset"
	updateLockStrength    = "UPDATE"
)

// ---------------------------------------------------------------------
// GORM Schema Definitions
// ---------------------------------------------------------------------

type UserModel struct {
	ID        string    `gorm:"primaryKey;type:varchar(36)"`
	Email     string    `gorm:"uniqueIndex;type:varchar(255);not null"`
	Password  []byte    `gorm:"not null"`
	Verified  bool      `gorm:"default:false;index"`
	CreatedAt time.Time `gorm:"autoCreateTime"`
	UpdatedAt time.Time `gorm:"autoUpdateTime"`
}

func (UserModel) TableName() string { return "auth_users" }

type RoleModel struct {
	UserID string `gorm:"primaryKey;type:varchar(36)"`
	Role   string `gorm:"primaryKey;type:varchar(64)"`
}

func (RoleModel) TableName() string { return "auth_roles" }

type PermissionModel struct {
	Role       string `gorm:"primaryKey;type:varchar(64)"`
	Permission string `gorm:"primaryKey;type:varchar(64)"`
}

func (PermissionModel) TableName() string { return "auth_permissions" }

type FeatureModel struct {
	UserID  string `gorm:"primaryKey;type:varchar(36)"`
	Feature string `gorm:"primaryKey;type:varchar(64)"`
}

func (FeatureModel) TableName() string { return "auth_user_features" }

type TenantMemberModel struct {
	TenantID string `gorm:"primaryKey;type:varchar(36)"`
	UserID   string `gorm:"primaryKey;type:varchar(36)"`
	Role     string `gorm:"type:varchar(64)"`
}

func (TenantMemberModel) TableName() string { return "auth_tenant_members" }

type TenantFeatureModel struct {
	TenantID string `gorm:"primaryKey;type:varchar(36)"`
	Feature  string `gorm:"primaryKey;type:varchar(64)"`
}

func (TenantFeatureModel) TableName() string { return "auth_tenant_features" }

type RefreshTokenModel struct {
	TokenID   string    `gorm:"primaryKey;type:varchar(36)"`
	UserID    string    `gorm:"index;type:varchar(36)"`
	ExpiresAt time.Time `gorm:"index"`
}

func (RefreshTokenModel) TableName() string { return "auth_refresh_tokens" }

type ActionTokenModel struct {
	Token     string    `gorm:"primaryKey;type:varchar(64)"`
	Type      string    `gorm:"index;type:varchar(16)"` // "verify" or "reset"
	UserID    string    `gorm:"index;type:varchar(36);not null"`
	ExpiresAt time.Time `gorm:"index"`
}

func (ActionTokenModel) TableName() string { return "auth_action_tokens" }

// OAuthAccountModel stores links between OAuth providers and local users.
type OAuthAccountModel struct {
	Provider       string `gorm:"primaryKey;type:varchar(64)"`
	ProviderUserID string `gorm:"primaryKey;type:varchar(128)"`
	UserID         string `gorm:"type:varchar(36);index;not null"`
}

func (OAuthAccountModel) TableName() string { return "auth_oauth_accounts" }

// ---------------------------------------------------------------------
// GORMStore Implementation
// ---------------------------------------------------------------------

// GORMStore implements the legacy Store interface. It is not a Service adapter.
type GORMStore struct {
	db *gorm.DB
}

// NewGORMStore migrates the legacy Store schema and returns its adapter.
func NewGORMStore(db *gorm.DB) (*GORMStore, error) {
	if db == nil {
		return nil, errors.New("auth: GORM database is required")
	}
	if err := db.AutoMigrate(
		&UserModel{},
		&RoleModel{},
		&PermissionModel{},
		&FeatureModel{},
		&TenantMemberModel{},
		&TenantFeatureModel{},
		&RefreshTokenModel{},
		&ActionTokenModel{},
		&OAuthAccountModel{},
	); err != nil {
		return nil, err
	}
	return &GORMStore{db: db}, nil
}

func (s *GORMStore) PruneExpiredTokens(ctx context.Context) error {
	now := time.Now()
	if err := s.db.WithContext(ctx).Where("expires_at < ?", now).Delete(&RefreshTokenModel{}).Error; err != nil {
		return err
	}
	return s.db.WithContext(ctx).Where("expires_at < ?", now).Delete(&ActionTokenModel{}).Error
}

func (s *GORMStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	var m UserModel
	// Use Silent logger to prevent GORM from logging "record not found" as a WARN.
	// In the context of Auth, an email not being found is an expected domain state.
	if err := s.db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)}).WithContext(ctx).Where("email = ?", email).First(&m).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrAccountNotFound
		}
		return nil, err
	}
	return mapToUser(&m), nil
}

func (s *GORMStore) GetUserByID(ctx context.Context, id string) (*User, error) {
	var m UserModel
	if err := s.db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)}).WithContext(ctx).Where("id = ?", id).First(&m).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrAccountNotFound
		}
		return nil, err
	}
	return mapToUser(&m), nil
}

func (s *GORMStore) CreateUser(ctx context.Context, u *User) error {
	m := mapFromUser(u)
	if err := s.db.WithContext(ctx).Create(m).Error; err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			return errors.New("user already exists")
		}
		return err
	}
	return nil
}

func (s *GORMStore) UpdateUser(ctx context.Context, u *User) error {
	return s.db.WithContext(ctx).Model(&UserModel{}).Where("id = ?", u.ID).Updates(mapFromUser(u)).Error
}

func (s *GORMStore) DeleteUser(ctx context.Context, id string) error {
	return s.db.WithContext(ctx).Where("id = ?", id).Delete(&UserModel{}).Error
}

func (s *GORMStore) GetRolePermissions(ctx context.Context, role string) ([]string, error) {
	var perms []string
	err := s.db.WithContext(ctx).Model(&PermissionModel{}).Where("role = ?", role).Pluck("permission", &perms).Error
	return perms, err
}

func (s *GORMStore) GetUserRoles(ctx context.Context, userID string) ([]string, error) {
	var roles []string
	err := s.db.WithContext(ctx).Model(&RoleModel{}).Where("user_id = ?", userID).Pluck("role", &roles).Error
	return roles, err
}

func (s *GORMStore) GetUserFeatures(ctx context.Context, userID string) ([]string, error) {
	var features []string
	err := s.db.WithContext(ctx).Model(&FeatureModel{}).Where("user_id = ?", userID).Pluck("feature", &features).Error
	return features, err
}

func (s *GORMStore) GetUserTenants(ctx context.Context, userID string) ([]TenantAccess, error) {
	var members []TenantMemberModel
	if err := s.db.WithContext(ctx).Where("user_id = ?", userID).Find(&members).Error; err != nil {
		return nil, err
	}
	out := make([]TenantAccess, len(members))
	for i, m := range members {
		out[i] = TenantAccess{TenantID: m.TenantID, Role: m.Role}
	}
	return out, nil
}

func (s *GORMStore) GetTenantRole(ctx context.Context, userID, tenantID string) (string, error) {
	var m TenantMemberModel
	if err := s.db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)}).WithContext(ctx).Where("user_id = ? AND tenant_id = ?", userID, tenantID).First(&m).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", nil
		}
		return "", err
	}
	return m.Role, nil
}

func (s *GORMStore) GetTenantFeatures(ctx context.Context, tenantID string) ([]string, error) {
	var features []string
	err := s.db.WithContext(ctx).Model(&TenantFeatureModel{}).Where("tenant_id = ?", tenantID).Pluck("feature", &features).Error
	return features, err
}

func (s *GORMStore) CreateRefreshToken(ctx context.Context, userID, tokenID string, expiry time.Time) error {
	return s.db.WithContext(ctx).Create(&RefreshTokenModel{TokenID: tokenID, UserID: userID, ExpiresAt: expiry}).Error
}

func (s *GORMStore) ValidateRefreshToken(ctx context.Context, tokenID string) (string, error) {
	var m RefreshTokenModel
	if err := s.db.WithContext(ctx).Where("token_id = ? AND expires_at > ?", tokenID, time.Now()).First(&m).Error; err != nil {
		return "", errors.New("invalid token")
	}
	return m.UserID, nil
}

func (s *GORMStore) RevokeRefreshToken(ctx context.Context, tokenID string) error {
	return s.db.WithContext(ctx).Where("token_id = ?", tokenID).Delete(&RefreshTokenModel{}).Error
}

func (s *GORMStore) RotateRefreshToken(ctx context.Context, oldTokenID, newTokenID string, expiry time.Time) (string, error) {
	var userID string
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing RefreshTokenModel
		if err := tx.Clauses(clause.Locking{Strength: updateLockStrength}).Where(
			"token_id = ? AND expires_at > ?", oldTokenID, time.Now(),
		).First(&existing).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrInvalidRefreshToken
			}
			return err
		}
		deleted := tx.Where("token_id = ? AND expires_at > ?", oldTokenID, time.Now()).Delete(&RefreshTokenModel{})
		if deleted.Error != nil {
			return deleted.Error
		}
		if deleted.RowsAffected != 1 {
			return ErrInvalidRefreshToken
		}
		if err := tx.Create(&RefreshTokenModel{TokenID: newTokenID, UserID: existing.UserID, ExpiresAt: expiry}).Error; err != nil {
			return err
		}
		userID = existing.UserID
		return nil
	})
	if err != nil {
		return "", err
	}
	return userID, nil
}

func (s *GORMStore) RevokeAllUserTokens(ctx context.Context, userID string) error {
	return s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&RefreshTokenModel{}).Error
}

func (s *GORMStore) CreateVerificationToken(ctx context.Context, userID, token string, expiry time.Time) error {
	return s.db.WithContext(ctx).Create(&ActionTokenModel{Token: actionTokenKey(token), Type: actionTokenTypeVerify, UserID: userID, ExpiresAt: expiry}).Error
}

func (s *GORMStore) GetVerificationToken(ctx context.Context, token string) (string, error) {
	return s.getActionToken(ctx, token, actionTokenTypeVerify)
}

func (s *GORMStore) DeleteVerificationToken(ctx context.Context, token string) error {
	return s.db.WithContext(ctx).Where("token = ? AND type = ?", actionTokenKey(token), actionTokenTypeVerify).Delete(&ActionTokenModel{}).Error
}

func (s *GORMStore) ConfirmEmailWithToken(ctx context.Context, token string, updatedAt time.Time) (*User, error) {
	var user *User
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		actionToken, err := consumeActionToken(tx, token, actionTokenTypeVerify, time.Now(), ErrInvalidVerificationToken)
		if err != nil {
			return err
		}
		result := tx.Model(&UserModel{}).Where("id = ?", actionToken.UserID).Updates(map[string]any{
			"verified": true, "updated_at": updatedAt,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			var existing UserModel
			if err := tx.Clauses(clause.Locking{Strength: updateLockStrength}).Where("id = ?", actionToken.UserID).First(&existing).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return ErrAccountNotFound
				}
				return err
			}
			if !existing.Verified {
				return errors.New("auth: email confirmation did not persist")
			}
		}
		if err := tx.Where("user_id = ?", actionToken.UserID).Delete(&RefreshTokenModel{}).Error; err != nil {
			return err
		}
		var model UserModel
		if err := tx.Where("id = ?", actionToken.UserID).First(&model).Error; err != nil {
			return err
		}
		user = mapToUser(&model)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return user, nil
}

func (s *GORMStore) ConsumeVerificationToken(ctx context.Context, userID, token string) error {
	result := s.db.WithContext(ctx).Where(
		"token = ? AND type = ? AND user_id = ? AND expires_at > ?",
		actionTokenKey(token), actionTokenTypeVerify, userID, time.Now(),
	).Delete(&ActionTokenModel{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrInvalidVerificationToken
	}
	return nil
}

func (s *GORMStore) CreateResetToken(ctx context.Context, userID, token string, expiry time.Time) error {
	return s.db.WithContext(ctx).Create(&ActionTokenModel{Token: actionTokenKey(token), Type: actionTokenTypeReset, UserID: userID, ExpiresAt: expiry}).Error
}

func (s *GORMStore) GetResetToken(ctx context.Context, token string) (string, error) {
	return s.getActionToken(ctx, token, actionTokenTypeReset)
}

func (s *GORMStore) DeleteResetToken(ctx context.Context, token string) error {
	return s.db.WithContext(ctx).Where("token = ? AND type = ?", actionTokenKey(token), actionTokenTypeReset).Delete(&ActionTokenModel{}).Error
}

func (s *GORMStore) ResetPasswordWithToken(ctx context.Context, token string, hashPassword func() ([]byte, error), updatedAt time.Time) error {
	if hashPassword == nil {
		return errors.New("password hash callback is required")
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		actionToken, consumeErr := consumeActionToken(tx, token, actionTokenTypeReset, time.Now(), ErrInvalidResetToken)
		if consumeErr != nil {
			return consumeErr
		}
		var user UserModel
		if userErr := tx.Clauses(clause.Locking{Strength: updateLockStrength}).Where("id = ?", actionToken.UserID).First(&user).Error; userErr != nil {
			if errors.Is(userErr, gorm.ErrRecordNotFound) {
				return ErrAccountNotFound
			}
			return userErr
		}
		passwordHash, err := hashPassword()
		if err != nil {
			return err
		}
		result := tx.Model(&UserModel{}).Where("id = ?", actionToken.UserID).Updates(map[string]any{
			"password": passwordHash, "updated_at": updatedAt,
		})
		if result.Error != nil {
			return result.Error
		}
		// MySQL may report zero changed rows for a matched no-op update.
		if result.RowsAffected == 0 {
			var existing UserModel
			if err := tx.Clauses(clause.Locking{Strength: updateLockStrength}).Where("id = ?", actionToken.UserID).First(&existing).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return ErrAccountNotFound
				}
				return err
			}
			if !bytes.Equal(existing.Password, passwordHash) {
				return errors.New("auth: password update did not persist requested password")
			}
		} else if result.RowsAffected != 1 {
			return errors.New("auth: password update affected multiple accounts")
		}
		if revokeErr := tx.Where("user_id = ?", actionToken.UserID).Delete(&RefreshTokenModel{}).Error; revokeErr != nil {
			return revokeErr
		}
		return tx.Where("user_id = ? AND type IN ?", actionToken.UserID, []string{actionTokenTypeReset, actionTokenTypeVerify}).Delete(&ActionTokenModel{}).Error
	})
}

func (s *GORMStore) GetOAuthAccount(ctx context.Context, provider, providerUserID string) (string, error) {
	var acc OAuthAccountModel
	err := s.db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)}).WithContext(ctx).
		Where("provider = ? AND provider_user_id = ?", provider, providerUserID).
		First(&acc).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", nil
		}
		return "", err
	}
	return acc.UserID, nil
}

func (s *GORMStore) LinkOAuthAccount(ctx context.Context, userID, provider, providerUserID string) error {
	acc := OAuthAccountModel{
		Provider:       provider,
		ProviderUserID: providerUserID,
		UserID:         userID,
	}
	return s.db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&acc).Error
}

func (s *GORMStore) getActionToken(ctx context.Context, token, typ string) (string, error) {
	var m ActionTokenModel
	if err := s.db.WithContext(ctx).Where("token = ? AND type = ? AND expires_at > ?", actionTokenKey(token), typ, time.Now()).First(&m).Error; err != nil {
		return "", errors.New("invalid or expired token")
	}
	return m.UserID, nil
}

func consumeActionToken(tx *gorm.DB, token, typ string, now time.Time, invalidTokenError error) (ActionTokenModel, error) {
	var actionToken ActionTokenModel
	if err := tx.Clauses(clause.Locking{Strength: updateLockStrength}).Where(
		"token = ? AND type = ? AND expires_at > ?", actionTokenKey(token), typ, now,
	).First(&actionToken).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ActionTokenModel{}, invalidTokenError
		}
		return ActionTokenModel{}, err
	}
	deleted := tx.Where(
		"token = ? AND type = ? AND user_id = ? AND expires_at > ?",
		actionTokenKey(token), typ, actionToken.UserID, now,
	).Delete(&ActionTokenModel{})
	if deleted.Error != nil {
		return ActionTokenModel{}, deleted.Error
	}
	if deleted.RowsAffected != 1 {
		return ActionTokenModel{}, invalidTokenError
	}
	return actionToken, nil
}

func mapToUser(m *UserModel) *User {
	return &User{ID: m.ID, Email: m.Email, Password: m.Password, Verified: m.Verified, CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}
}

func mapFromUser(u *User) *UserModel {
	return &UserModel{ID: u.ID, Email: u.Email, Password: u.Password, Verified: u.Verified, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt}
}
