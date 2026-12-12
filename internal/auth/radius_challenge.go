package auth

import (
	"context"
	"encoding/hex"
	"strings"
	"time"

	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
)

const radiusChallengeTTL = 2 * time.Minute

func (s *Service) BeginRADIUSChallenge(ctx context.Context, username, password string, meta Metadata) string {
	started := time.Now()
	s.metrics.AuthAttempts.Add(1)
	username = strings.ToLower(strings.TrimSpace(username))
	if !s.loadPolicy(ctx, &meta) {
		s.failure(ctx, store.User{}, username, "policy_unavailable", "", meta, started)
		return ""
	}
	result := s.verifyRADIUSPrimary(ctx, username, password, meta, started)
	if !result.OK {
		return ""
	}
	mfa, err := s.store.MFA(ctx, result.User.ID)
	if err != nil || mfa.Status != "active" || mfa.SecretCiphertext == "" {
		s.failure(ctx, result.User, username, "mfa_not_enrolled", result.User.SourceType, meta, started)
		return ""
	}
	state, err := security.RandomToken(32)
	if err != nil || s.redis.Set(ctx, radiusChallengeKey(username, state, meta), result.User.ID, radiusChallengeTTL).Err() != nil {
		s.failure(ctx, store.User{}, username, "challenge_unavailable", result.User.SourceType, meta, started)
		return ""
	}
	return state
}

func (s *Service) CompleteRADIUSChallenge(ctx context.Context, username, state, code string, meta Metadata) Result {
	started := time.Now()
	s.metrics.AuthAttempts.Add(1)
	username = strings.ToLower(strings.TrimSpace(username))
	if !s.loadPolicy(ctx, &meta) {
		return s.failure(ctx, store.User{}, username, "policy_unavailable", "", meta, started)
	}
	if username == "" || !validUsername(username) {
		return Result{Reason: "invalid_credentials"}
	}
	if reason := s.loginLimit(ctx, username, meta, "otp"); reason != "" {
		return Result{Reason: reason}
	}
	id, err := s.redis.GetDel(ctx, radiusChallengeKey(username, state, meta)).Result()
	if err != nil {
		return s.failure(ctx, store.User{}, username, "invalid_challenge", "", meta, started)
	}
	user, err := s.store.UserByUsername(ctx, username)
	if err != nil || user.ID != id || user.Status == "disabled" || (meta.RequireDirectory && !directoryBacked(user)) {
		return s.failure(ctx, store.User{}, username, "account_unavailable", "", meta, started)
	}
	if user.Status == "locked" && (user.LockedUntil == nil || user.LockedUntil.After(time.Now())) {
		return s.failure(ctx, user, username, "account_locked", user.SourceType, meta, started)
	}
	return s.authenticateSecondFactor(ctx, user, username, code, meta, started)
}

func radiusChallengeKey(username, state string, meta Metadata) string {
	mode := "any"
	if meta.RequireDirectory {
		mode = "directory"
	}
	raw := strings.Join([]string{mode, meta.RadiusClientID, meta.SourceIP, username, state}, "\x00")
	return "fortimfa:radius-challenge:" + hex.EncodeToString(security.TokenHash(raw))
}
