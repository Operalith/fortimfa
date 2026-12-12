package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrNotFound = errors.New("not found")
var ErrUsernameTaken = errors.New("username already registered")

const userSelect = `SELECT u.id, u.username, COALESCE(u.display_name,''), u.status, u.source_id,
	COALESCE(ds.type,'local'), u.local_password_hash, u.failed_attempts, u.locked_until,
	COALESCE(mc.status,'not_enrolled'), u.created_at
	FROM users u LEFT JOIN directory_sources ds ON ds.id=u.source_id
	LEFT JOIN mfa_credentials mc ON mc.user_id=u.id AND mc.method='totp'`

func scanUser(row pgx.Row) (User, error) {
	var user User
	if err := row.Scan(&user.ID, &user.Username, &user.DisplayName, &user.Status, &user.SourceID,
		&user.SourceType, &user.PasswordHash, &user.FailedAttempts, &user.LockedUntil, &user.MFAStatus, &user.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	return user, nil
}

func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(s.db.QueryRow(ctx, userSelect+` WHERE lower(u.username)=lower($1)
		AND (SELECT count(*) FROM users WHERE lower(username)=lower($1))=1`, username))
}

func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	return scanUser(s.db.QueryRow(ctx, userSelect+` WHERE u.id=$1`, id))
}

func (s *Store) CreateLocalUser(ctx context.Context, username, displayName, passwordHash string) (User, error) {
	var id string
	err := s.createUser(ctx, username, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO users(username, display_name, local_password_hash, preferred_channel, sms_enabled)
			VALUES(lower($1), NULLIF($2,''), $3, 'totp', false) RETURNING id`, username, displayName, passwordHash).Scan(&id)
	})
	if err != nil {
		return User{}, fmt.Errorf("create local user: %w", err)
	}
	return s.UserByID(ctx, id)
}

func (s *Store) createUser(ctx context.Context, username string, insert func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Login names share one namespace across local and directory accounts.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(lower($1), 0))`, username); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE lower(username)=lower($1))`, username).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrUsernameTaken
		}
		return insert(tx)
	})
}

func (s *Store) ListUsers(ctx context.Context, query string, limit int) ([]User, error) {
	rows, err := s.db.Query(ctx, userSelect+` WHERE ($1='' OR u.username ILIKE '%'||$1||'%' OR u.display_name ILIKE '%'||$1||'%')
		ORDER BY u.username LIMIT $2`, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		var user User
		if err := rows.Scan(&user.ID, &user.Username, &user.DisplayName, &user.Status, &user.SourceID,
			&user.SourceType, &user.PasswordHash, &user.FailedAttempts, &user.LockedUntil, &user.MFAStatus, &user.CreatedAt); err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

func (s *Store) TakenUsernames(ctx context.Context, usernames []string) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT DISTINCT lower(username) FROM users WHERE lower(username) = ANY($1::text[])`, usernames)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (s *Store) SetUserStatus(ctx context.Context, id, status string) error {
	tag, err := s.db.Exec(ctx, `UPDATE users SET status=$2 WHERE id=$1`, id, status)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UnlockUser(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx, `UPDATE users SET failed_attempts=0, locked_until=NULL,
		status=CASE WHEN status='locked' THEN 'active' ELSE status END WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordAuthFailure(ctx context.Context, id string, maxAttempts int, lockout time.Duration) (bool, error) {
	var locked bool
	err := s.db.QueryRow(ctx, `UPDATE users SET
		failed_attempts=(CASE WHEN status='locked' THEN 0 ELSE failed_attempts END)+1,
		locked_until=CASE WHEN (CASE WHEN status='locked' THEN 0 ELSE failed_attempts END)+1 >= $2
			THEN NOW()+$3::interval ELSE NULL END,
		status=CASE WHEN (CASE WHEN status='locked' THEN 0 ELSE failed_attempts END)+1 >= $2 THEN 'locked' ELSE 'active' END
		WHERE id=$1 AND (status='active' OR (status='locked' AND locked_until<=NOW()))
		RETURNING status='locked'`, id, maxAttempts, lockout.String()).Scan(&locked)
	return locked, err
}

func (s *Store) RecordAuthSuccess(ctx context.Context, id string) error {
	tag, err := s.db.Exec(ctx, `UPDATE users SET failed_attempts=0, locked_until=NULL, status='active',last_login_at=NOW()
		WHERE id=$1 AND (status='active' OR (status='locked' AND locked_until<=NOW()))`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) RecordPortalLogin(ctx context.Context, id string) error {
	// A password-only portal sign-in cannot clear RADIUS MFA failures.
	tag, err := s.db.Exec(ctx, `UPDATE users SET last_login_at=NOW(),
		failed_attempts=CASE WHEN status='locked' THEN 0 ELSE failed_attempts END, locked_until=NULL, status='active'
		WHERE id=$1 AND (status='active' OR (status='locked' AND locked_until<=NOW()))`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) Dashboard(ctx context.Context) (Dashboard, error) {
	var d Dashboard
	err := s.db.QueryRow(ctx, `SELECT
		COUNT(*)::int,
		COUNT(*) FILTER (WHERE mc.status='active')::int,
		COUNT(*) FILTER (WHERE mc.status IS NULL OR mc.status<>'active')::int,
		COUNT(*) FILTER (WHERE u.status='active')::int,
		COUNT(*) FILTER (WHERE u.status='disabled')::int,
		COUNT(*) FILTER (WHERE u.status='locked' OR u.locked_until>NOW())::int
		FROM users u LEFT JOIN mfa_credentials mc ON mc.user_id=u.id AND mc.method='totp'`).Scan(
		&d.TotalUsers, &d.EnrolledUsers, &d.Unenrolled, &d.ActiveUsers, &d.DisabledUsers, &d.LockedUsers)
	if err != nil {
		return d, err
	}
	err = s.db.QueryRow(ctx, `SELECT COUNT(*) FILTER (WHERE result='success')::int,
		COUNT(*) FILTER (WHERE result='failure')::int FROM authentication_events WHERE created_at > NOW()-INTERVAL '24 hours'`).Scan(&d.AuthSuccess24h, &d.AuthFailure24h)
	return d, err
}
