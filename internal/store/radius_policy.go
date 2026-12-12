package store

import (
	"context"
	"errors"

	"github.com/Operalith/fortimfa/internal/config"
	"github.com/jackc/pgx/v5"
)

type RadiusPolicy struct {
	Version                     int64
	AcceptRequests              bool
	Challenge                   bool
	RequireMessageAuthenticator bool
	RequireDirectory            bool
	PilotUsername               string
}

func (s *Store) RadiusPolicy(ctx context.Context, defaults config.RadiusConfig) (RadiusPolicy, error) {
	var policy RadiusPolicy
	err := s.db.QueryRow(ctx, `SELECT version,accept_requests,challenge,require_message_authenticator,require_directory,pilot_username
		FROM radius_policy WHERE singleton`).Scan(&policy.Version, &policy.AcceptRequests, &policy.Challenge,
		&policy.RequireMessageAuthenticator, &policy.RequireDirectory, &policy.PilotUsername)
	if errors.Is(err, pgx.ErrNoRows) {
		return RadiusPolicy{AcceptRequests: true, Challenge: defaults.Challenge,
			RequireMessageAuthenticator: defaults.RequireMessageAuthenticator, RequireDirectory: defaults.RequireDirectory,
			PilotUsername: defaults.PilotUsername}, nil
	}
	return policy, err
}

var ErrRadiusPolicyChanged = errors.New("RADIUS policy changed")

func (s *Store) SaveRadiusPolicy(ctx context.Context, policy RadiusPolicy) error {
	tag, err := s.db.Exec(ctx, `INSERT INTO radius_policy
		(accept_requests,challenge,require_message_authenticator,require_directory,pilot_username)
		SELECT $1::boolean,$2::boolean,$3::boolean,$4::boolean,$5::varchar
		WHERE $6::bigint=0 OR EXISTS (SELECT 1 FROM radius_policy WHERE singleton)
		ON CONFLICT (singleton) DO UPDATE SET accept_requests=EXCLUDED.accept_requests,challenge=EXCLUDED.challenge,
			require_message_authenticator=EXCLUDED.require_message_authenticator,require_directory=EXCLUDED.require_directory,
			pilot_username=EXCLUDED.pilot_username,version=radius_policy.version+1
		WHERE radius_policy.version=$6`, policy.AcceptRequests, policy.Challenge,
		policy.RequireMessageAuthenticator, policy.RequireDirectory, policy.PilotUsername, policy.Version)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrRadiusPolicyChanged
	}
	return err
}
