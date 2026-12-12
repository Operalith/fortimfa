package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var ErrMFAAlreadyActive = errors.New("MFA is already active")
var ErrEnrollmentChanged = errors.New("the pending enrollment changed")

func (s *Store) BeginEnrollment(ctx context.Context, userID, encryptedSecret, issuer string) error {
	tag, err := s.db.Exec(ctx, `INSERT INTO mfa_credentials(user_id,method,status,pending_secret_ciphertext,issuer)
		VALUES($1,'totp','pending',$2,$3)
		ON CONFLICT(user_id,method) DO UPDATE SET pending_secret_ciphertext=EXCLUDED.pending_secret_ciphertext,
		status='pending',issuer=EXCLUDED.issuer WHERE mfa_credentials.status<>'active'`, userID, encryptedSecret, issuer)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrMFAAlreadyActive
	}
	return err
}

func (s *Store) MFA(ctx context.Context, userID string) (MFACredential, error) {
	var mfa MFACredential
	err := s.db.QueryRow(ctx, `SELECT status,COALESCE(secret_ciphertext,''),COALESCE(pending_secret_ciphertext,''),issuer,last_used_step
		FROM mfa_credentials WHERE user_id=$1 AND method='totp'`, userID).Scan(
		&mfa.Status, &mfa.SecretCiphertext, &mfa.PendingSecretCiphertext, &mfa.Issuer, &mfa.LastUsedStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return MFACredential{}, ErrNotFound
	}
	return mfa, err
}

func (s *Store) ActivateEnrollment(ctx context.Context, userID, confirmedSecret string, confirmedStep int64, recoveryHashes [][]byte) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE mfa_credentials SET secret_ciphertext=pending_secret_ciphertext,
			pending_secret_ciphertext=NULL,status='active',activated_at=NOW(),last_used_step=NULLIF($3,0)
			WHERE user_id=$1 AND method='totp' AND status='pending' AND pending_secret_ciphertext=$2`,
			userID, confirmedSecret, confirmedStep)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrEnrollmentChanged
		}
		return replaceRecoveryCodes(ctx, tx, userID, recoveryHashes)
	})
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID, secret string, step int64, hashes [][]byte) (bool, error) {
	var consumed bool
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var err error
		consumed, err = consumeTOTPStep(ctx, tx.Exec, userID, secret, step)
		if err != nil || !consumed {
			return err
		}
		return replaceRecoveryCodes(ctx, tx, userID, hashes)
	})
	return consumed && err == nil, err
}

func replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, userID string, hashes [][]byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO recovery_codes(user_id,code_hash) SELECT $1,hash FROM unnest($2::bytea[]) AS hashes(hash)`,
		userID, hashes)
	return err
}

func (s *Store) ResetMFA(ctx context.Context, userID string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM mfa_credentials WHERE user_id=$1`, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id=$1`, userID)
		return err
	})
}

// ConsumeTOTPStep advances the counter only on the credential the caller verified.
func (s *Store) ConsumeTOTPStep(ctx context.Context, userID, secret string, step int64) (bool, error) {
	return consumeTOTPStep(ctx, s.db.Exec, userID, secret, step)
}

func consumeTOTPStep(ctx context.Context, exec func(context.Context, string, ...any) (pgconn.CommandTag, error),
	userID, secret string, step int64) (bool, error) {
	tag, err := exec(ctx, `UPDATE mfa_credentials SET last_used_step=$3 WHERE user_id=$1 AND method='totp' AND status='active'
		AND secret_ciphertext=$2 AND (last_used_step IS NULL OR last_used_step<$3)`, userID, secret, step)
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID string, codeHash []byte) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE recovery_codes SET used_at=NOW() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`, userID, codeHash)
	return err == nil && tag.RowsAffected() == 1, err
}
