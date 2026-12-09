package store

import (
	"context"
	"errors"
	"time"

	"github.com/Operalith/fortimfa/internal/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type AuthenticationPolicy struct {
	config.AuthConfig
	Version int64
}

func (s *Store) AuthenticationPolicy(ctx context.Context, defaults config.AuthConfig) (AuthenticationPolicy, error) {
	var policy AuthenticationPolicy
	var skew int
	var lockout int64
	err := s.db.QueryRow(ctx, `SELECT version,totp_issuer,totp_skew,max_failed_attempts,lockout_ns,rate_limit_per_minute
		FROM authentication_policy WHERE singleton`).Scan(
		&policy.Version, &policy.TOTPIssuer, &skew, &policy.MaxFailedAttempts, &lockout, &policy.RateLimitPerMinute)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuthenticationPolicy{AuthConfig: defaults}, nil
	}
	policy.TOTPSkew = uint(skew)
	policy.LockoutDuration = time.Duration(lockout)
	return policy, err
}

var ErrAuthenticationPolicyChanged = errors.New("authentication policy changed")

func (s *Store) SaveAuthenticationPolicy(ctx context.Context, policy AuthenticationPolicy) error {
	args := []any{policy.TOTPIssuer, int(policy.TOTPSkew), policy.MaxFailedAttempts, int64(policy.LockoutDuration), policy.RateLimitPerMinute}
	var tag pgconn.CommandTag
	var err error
	if policy.Version == 0 {
		tag, err = s.db.Exec(ctx, `INSERT INTO authentication_policy
			(totp_issuer,totp_skew,max_failed_attempts,lockout_ns,rate_limit_per_minute)
			VALUES($1,$2,$3,$4,$5) ON CONFLICT (singleton) DO NOTHING`, args...)
	} else {
		tag, err = s.db.Exec(ctx, `UPDATE authentication_policy SET totp_issuer=$1,totp_skew=$2,max_failed_attempts=$3,
			lockout_ns=$4,rate_limit_per_minute=$5,version=version+1 WHERE singleton AND version=$6`,
			append(args, policy.Version)...)
	}
	if err == nil && tag.RowsAffected() == 0 {
		return ErrAuthenticationPolicyChanged
	}
	return err
}
