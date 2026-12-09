package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"strings"
	"time"

	"github.com/Operalith/fortimfa/internal/config"
	"github.com/Operalith/fortimfa/internal/observability"
	"github.com/Operalith/fortimfa/internal/security"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/redis/go-redis/v9"
)

type Metadata struct {
	Source           string
	SourceIP         string
	RadiusClientID   string
	RequireDirectory bool
	policy           config.AuthConfig
}

type Result struct {
	OK           bool
	Reason       string
	SecondFactor string
	User         store.User
	RADIUSGroups []string
}

type Service struct {
	store             *store.Store
	redis             *redis.Client
	cipher            *security.Cipher
	totp              *security.TOTP
	cfg               config.AuthConfig
	logger            *slog.Logger
	metrics           *observability.Metrics
	dummyPasswordHash string
}

func New(store *store.Store, redisClient *redis.Client, cipher *security.Cipher, totpManager *security.TOTP, cfg config.AuthConfig, logger *slog.Logger, metrics *observability.Metrics) *Service {
	dummy, _ := security.HashPassword("fortimfa dummy credential only")
	return &Service{store: store, redis: redisClient, cipher: cipher, totp: totpManager, cfg: cfg, logger: logger, metrics: metrics, dummyPasswordHash: dummy}
}

func (s *Service) Authenticate(ctx context.Context, username, primaryPassword, secondFactor string, meta Metadata) Result {
	started := time.Now()
	s.metrics.AuthAttempts.Add(1)
	username = strings.TrimSpace(strings.ToLower(username))
	if username == "" || primaryPassword == "" || secondFactor == "" {
		return s.failure(ctx, store.User{}, username, "missing_credentials", "", meta, started)
	}
	if !s.loadPolicy(ctx, &meta) {
		return s.failure(ctx, store.User{}, username, "policy_unavailable", "", meta, started)
	}
	result := s.verifyRADIUSPrimary(ctx, username, primaryPassword, meta, started)
	if !result.OK {
		return result
	}
	return s.authenticateSecondFactor(ctx, result.User, username, secondFactor, meta, started)
}

func (s *Service) verifyRADIUSPrimary(ctx context.Context, username, password string, meta Metadata, started time.Time) Result {
	if username == "" || password == "" {
		return s.failure(ctx, store.User{}, username, "missing_credentials", "", meta, started)
	}
	if !s.withinRateLimit(ctx, username, meta) {
		return s.failure(ctx, store.User{}, username, "rate_limited", "", meta, started)
	}
	user, err := s.store.UserByUsername(ctx, username)
	if err != nil {
		_ = security.VerifyPassword(s.dummyPasswordHash, password)
		return s.failure(ctx, store.User{}, username, "invalid_credentials", "", meta, started)
	}
	if user.Status == "disabled" {
		return s.failure(ctx, user, username, "account_unavailable", "", meta, started)
	}
	if user.Status == "locked" && (user.LockedUntil == nil || user.LockedUntil.After(time.Now())) {
		return s.failure(ctx, user, username, "account_locked", "", meta, started)
	}
	if meta.RequireDirectory && !directoryBacked(user) {
		return s.failure(ctx, store.User{}, username, "directory_required", "", meta, started)
	}
	primaryMethod := user.SourceType
	if !s.verifyPrimary(ctx, user, password) {
		return s.failure(ctx, user, username, "invalid_credentials", primaryMethod, meta, started)
	}
	return Result{OK: true, User: user}
}

func directoryBacked(user store.User) bool {
	return user.SourceID != nil && (user.SourceType == "ldap" || user.SourceType == "active_directory")
}

func (s *Service) authenticateSecondFactor(ctx context.Context, user store.User, username, secondFactor string, meta Metadata, started time.Time) Result {
	primaryMethod := user.SourceType
	mfa, err := s.store.MFA(ctx, user.ID)
	if err != nil || mfa.Status != "active" || mfa.SecretCiphertext == "" {
		return s.failure(ctx, user, username, "mfa_not_enrolled", primaryMethod, meta, started)
	}
	method := "totp"
	totp := s.totp.WithPolicy(meta.policy.TOTPIssuer, meta.policy.TOTPSkew)
	step, valid := totp.Verify(mfa.SecretCiphertext, secondFactor, time.Now())
	if valid {
		consumed, err := s.store.ConsumeTOTPStep(ctx, user.ID, step)
		if err != nil || !consumed {
			return s.failure(ctx, user, username, "otp_replay", primaryMethod, meta, started)
		}
	} else {
		method = "recovery_code"
		consumed, err := s.store.ConsumeRecoveryCode(ctx, user.ID, security.RecoveryCodeHash(secondFactor))
		if err != nil || !consumed {
			s.metrics.TOTPFailure.Add(1)
			return s.failure(ctx, user, username, "invalid_second_factor", primaryMethod, meta, started)
		}
	}
	groups, err := s.radiusGroups(ctx, user)
	if err != nil {
		s.logger.Warn("RADIUS group lookup failed", "username", username, "error", err.Error())
		return s.failure(ctx, user, username, "radius_group_lookup_failed", primaryMethod, meta, started)
	}
	_ = s.store.RecordAuthSuccess(ctx, user.ID)
	s.metrics.AuthSuccess.Add(1)
	latency := int(time.Since(started).Milliseconds())
	_ = s.store.RecordAuthEvent(ctx, user.ID, username, meta.Source, primaryMethod, method, "success", "authenticated", meta.SourceIP, meta.RadiusClientID, latency)
	s.logger.Info("authentication completed", "component", "auth", "username", username, "source_ip", meta.SourceIP, "source", meta.Source, "method", method, "result", "success", "latency_ms", latency)
	return Result{OK: true, Reason: "authenticated", SecondFactor: method, User: user, RADIUSGroups: groups}
}

// AuthenticatePrimary is used for self-service portal login before TOTP has
// been enrolled. It deliberately does not grant VPN access.
func (s *Service) AuthenticatePrimary(ctx context.Context, username, password string, meta Metadata) Result {
	started := time.Now()
	s.metrics.AuthAttempts.Add(1)
	username = strings.TrimSpace(strings.ToLower(username))
	if !s.loadPolicy(ctx, &meta) {
		return s.failure(ctx, store.User{}, username, "policy_unavailable", "", meta, started)
	}
	if username == "" || password == "" || !s.withinRateLimit(ctx, username, meta) {
		return s.failure(ctx, store.User{}, username, "invalid_credentials", "", meta, started)
	}
	user, err := s.store.UserByUsername(ctx, username)
	if err != nil {
		_ = security.VerifyPassword(s.dummyPasswordHash, password)
		return s.failure(ctx, store.User{}, username, "invalid_credentials", "", meta, started)
	}
	if user.Status == "disabled" || (user.Status == "locked" && (user.LockedUntil == nil || user.LockedUntil.After(time.Now()))) || !s.verifyPrimary(ctx, user, password) {
		if err != nil {
			user = store.User{}
		}
		return s.failure(ctx, user, username, "invalid_credentials", user.SourceType, meta, started)
	}
	_ = s.store.RecordAuthSuccess(ctx, user.ID)
	s.metrics.AuthSuccess.Add(1)
	_ = s.store.RecordAuthEvent(ctx, user.ID, username, meta.Source, user.SourceType, "", "success", "portal_login", meta.SourceIP, "", int(time.Since(started).Milliseconds()))
	return Result{OK: true, Reason: "authenticated", User: user}
}

func (s *Service) verifyPrimary(ctx context.Context, user store.User, password string) bool {
	if user.SourceID == nil || user.SourceType == "local" {
		return user.PasswordHash != nil && security.VerifyPassword(*user.PasswordHash, password)
	}
	source, err := s.store.DirectorySourceByID(ctx, *user.SourceID)
	return err == nil && s.authenticateLDAP(ctx, source, user.Username, password)
}

func (s *Service) failure(ctx context.Context, user store.User, username, reason, primary string, meta Metadata, started time.Time) Result {
	locked := false
	if user.ID != "" && reason != "account_locked" && reason != "account_unavailable" && reason != "rate_limited" &&
		reason != "radius_group_lookup_failed" {
		locked, _ = s.store.RecordAuthFailure(ctx, user.ID, meta.policy.MaxFailedAttempts, meta.policy.LockoutDuration)
	}
	if locked {
		reason = "account_locked"
		_ = s.store.Audit(ctx, "system", "", "account.locked", "user", user.ID, "warning", meta.SourceIP, map[string]any{"source": meta.Source})
	}
	s.metrics.AuthFailure.Add(1)
	latency := int(time.Since(started).Milliseconds())
	_ = s.store.RecordAuthEvent(ctx, user.ID, username, meta.Source, primary, "", "failure", reason, meta.SourceIP, meta.RadiusClientID, latency)
	s.logger.Warn("authentication completed", "component", "auth", "username", username, "source_ip", meta.SourceIP, "source", meta.Source, "result", "failure", "reason", reason, "latency_ms", latency)
	return Result{OK: false, Reason: reason, User: user}
}

func (s *Service) loadPolicy(ctx context.Context, meta *Metadata) bool {
	policy, err := s.store.AuthenticationPolicy(ctx, s.cfg)
	if err != nil {
		return false
	}
	meta.policy = policy.AuthConfig
	return true
}

func (s *Service) withinRateLimit(ctx context.Context, username string, meta Metadata) bool {
	keyHash := sha256.Sum256([]byte(username + "\x00" + meta.SourceIP + "\x00" + meta.Source))
	key := "fortimfa:rate:" + hex.EncodeToString(keyHash[:])
	pipe := s.redis.TxPipeline()
	count := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, time.Minute)
	if _, err := pipe.Exec(ctx); err != nil {
		return false
	}
	return count.Val() <= int64(meta.policy.RateLimitPerMinute)
}
