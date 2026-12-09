package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

func (s *Store) BeginEnrollment(ctx context.Context, userID, encryptedSecret, issuer string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO mfa_credentials(user_id,method,status,pending_secret_ciphertext,issuer)
		VALUES($1,'totp','pending',$2,$3)
		ON CONFLICT(user_id,method) DO UPDATE SET pending_secret_ciphertext=EXCLUDED.pending_secret_ciphertext,
		status=CASE WHEN mfa_credentials.status='active' THEN 'active' ELSE 'pending' END, issuer=EXCLUDED.issuer`, userID, encryptedSecret, issuer)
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

func (s *Store) ActivateEnrollment(ctx context.Context, userID string, confirmedStep int64, recoveryHashes [][]byte) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var pending string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(pending_secret_ciphertext,'') FROM mfa_credentials
		WHERE user_id=$1 AND method='totp' FOR UPDATE`, userID).Scan(&pending); err != nil {
		return err
	}
	if pending == "" {
		return fmt.Errorf("no pending enrollment")
	}
	if _, err := tx.Exec(ctx, `UPDATE mfa_credentials SET secret_ciphertext=pending_secret_ciphertext,
		pending_secret_ciphertext=NULL,status='active',activated_at=NOW(),last_used_step=NULLIF($2,0) WHERE user_id=$1`, userID, confirmedStep); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, hash := range recoveryHashes {
		if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes(user_id,code_hash) VALUES($1,$2)`, userID, hash); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes [][]byte) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var active bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mfa_credentials WHERE user_id=$1 AND status='active')`, userID).Scan(&active); err != nil {
		return err
	}
	if !active {
		return fmt.Errorf("MFA is not active")
	}
	if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, err := tx.Exec(ctx, `INSERT INTO recovery_codes(user_id,code_hash) VALUES($1,$2)`, userID, hash); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) ResetMFA(ctx context.Context, userID string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_credentials WHERE user_id=$1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ConsumeTOTP atomically advances the replay counter after the caller has
// cryptographically verified the code against the returned credential.
func (s *Store) ConsumeTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE mfa_credentials SET last_used_step=$2 WHERE user_id=$1 AND status='active'
		AND (last_used_step IS NULL OR last_used_step<$2)`, userID, step)
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID string, codeHash []byte) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE recovery_codes SET used_at=NOW() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL`, userID, codeHash)
	return err == nil && tag.RowsAffected() == 1, err
}
