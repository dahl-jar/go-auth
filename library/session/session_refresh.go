package session

import (
	"context"
	"errors"
	"time"
)

const (
	rotationPurpose = "refresh rotation v1"
	maxReuseSteps   = 10
	refreshWindow   = 10 * time.Second
)

type refreshState struct {
	token             StoredRefreshToken
	refreshToken      string
	userID            int64
	credentialVersion int
	now               time.Time
	deleted           bool
	reused            bool
}

type refreshResult struct {
	grant         Grant
	replayOwnerID *int64
	reused        bool
}

func (service *Service) Refresh(ctx context.Context, refreshToken string) (Grant, error) {
	if refreshToken == "" {
		service.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, "empty token")
		return Grant{}, ErrInvalidRefreshToken
	}
	var result refreshResult
	err := service.config.Store.InTransaction(ctx, func(transaction Tx) error {
		var err error
		result, err = service.rotate(ctx, transaction, refreshToken)
		return err
	})
	if result.replayOwnerID != nil {
		service.config.Logger.WarnContext(ctx, refreshRefused, userKey, *result.replayOwnerID, reasonKey, "token replay")
		if err != nil {
			return Grant{}, errors.Join(ErrInvalidRefreshToken, err)
		}
		return Grant{}, ErrInvalidRefreshToken
	}
	if err != nil {
		return Grant{}, err
	}
	message := "rotated refresh token"
	if result.reused {
		message = "reused refresh token"
	}
	service.config.Logger.InfoContext(ctx, message, userKey, result.grant.UserID)
	return result.grant, nil
}

func (service *Service) replay(ctx context.Context, transaction Tx, userID int64, now time.Time) (refreshResult, error) {
	_, err := transaction.RevokeUserRefreshTokens(ctx, userID, now)
	return refreshResult{replayOwnerID: &userID}, err
}

func (storedToken StoredRefreshToken) wasRotated() bool {
	return storedToken.RevokedAt != nil && storedToken.ReplacedBy != nil
}

func (storedToken StoredRefreshToken) inactiveReason(now time.Time) string {
	if storedToken.RevokedAt != nil {
		return "token revoked"
	}
	if !now.Before(storedToken.ExpiresAt) {
		return "token expired"
	}
	return ""
}

func (service *Service) rotate(ctx context.Context, transaction Tx, refreshToken string) (refreshResult, error) {
	tokenHash := service.tokens.Digest(refreshToken)
	userID, credentialVersion, deleted, err := transaction.LockUserByRefreshTokenHash(ctx, tokenHash)
	if errors.Is(err, ErrUserNotFound) {
		service.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, missingOwner)
		return refreshResult{}, ErrInvalidRefreshToken
	}
	if err != nil {
		return refreshResult{}, err
	}
	token, err := transaction.LockRefreshToken(ctx, tokenHash)
	if errors.Is(err, ErrRefreshTokenNotFound) {
		service.config.Logger.WarnContext(ctx, refreshRefused, userKey, userID, reasonKey, "token not found")
		return refreshResult{}, ErrInvalidRefreshToken
	}
	if err != nil {
		return refreshResult{}, err
	}
	return service.walkReplacements(ctx, transaction, refreshState{
		token: token, refreshToken: refreshToken, userID: userID,
		credentialVersion: credentialVersion, now: service.config.Now(),
		deleted: deleted, reused: token.wasRotated(),
	})
}

func (service *Service) walkReplacements(ctx context.Context, transaction Tx, state refreshState) (refreshResult, error) {
	for steps := 0; state.token.wasRotated(); steps++ {
		if !state.now.Before(state.token.RevokedAt.Add(refreshWindow)) {
			return service.replay(ctx, transaction, state.userID, state.now)
		}
		if state.deleted {
			break
		}
		if steps == maxReuseSteps {
			service.config.Logger.WarnContext(ctx, refreshRefused, userKey, state.userID, reasonKey, "too many rotations")
			return refreshResult{}, ErrInvalidRefreshToken
		}
		state.refreshToken = service.tokens.Derive(rotationPurpose, state.refreshToken)
		var err error
		state.token, err = transaction.LockRefreshToken(ctx, service.tokens.Digest(state.refreshToken))
		if errors.Is(err, ErrRefreshTokenNotFound) {
			return service.replay(ctx, transaction, state.userID, state.now)
		}
		if err != nil {
			return refreshResult{}, err
		}
	}
	return service.finishRefresh(ctx, transaction, state)
}

func (service *Service) finishRefresh(ctx context.Context, transaction Tx, state refreshState) (refreshResult, error) {
	if state.deleted {
		service.config.Logger.WarnContext(ctx, refreshRefused, reasonKey, missingOwner)
		return refreshResult{}, ErrInvalidRefreshToken
	}
	if reason := state.token.inactiveReason(state.now); reason != "" {
		service.config.Logger.WarnContext(ctx, refreshRefused, userKey, state.userID, reasonKey, reason)
		return refreshResult{}, ErrInvalidRefreshToken
	}
	if state.reused {
		grant, err := service.issueGrant(Grant{
			UserID: state.userID, RefreshToken: state.refreshToken,
			RefreshExpiresAt: state.token.ExpiresAt, Persistent: state.token.Persistent,
		}, state.credentialVersion)
		return refreshResult{grant: grant, reused: true}, err
	}
	newToken := NewRefreshToken{UserID: state.userID, IssuedAt: state.now, ExpiresAt: state.token.ExpiresAt, Persistent: state.token.Persistent}
	successor := service.tokens.Derive(rotationPurpose, state.refreshToken)
	grant, replacementID, err := service.grant(ctx, transaction, newToken, state.credentialVersion, successor)
	if err != nil {
		return refreshResult{}, err
	}
	if err := transaction.MarkRefreshTokenRotated(ctx, state.token.ID, replacementID, state.now); err != nil {
		return refreshResult{}, err
	}
	return refreshResult{grant: grant}, nil
}
