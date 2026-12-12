package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Store) CreateAdmin(ctx context.Context, username, passwordHash, fullName string) (Admin, error) {
	return s.CreateAdminWithRole(ctx, username, passwordHash, fullName, "super_admin")
}

func (s *Store) CreateAdminWithRole(ctx context.Context, username, passwordHash, fullName, role string) (Admin, error) {
	var admin Admin
	err := s.db.QueryRow(ctx, `INSERT INTO admin_users(username,password_hash,full_name,role)
		VALUES(lower($1),$2,NULLIF($3,''),$4)
		RETURNING id,username,password_hash,COALESCE(full_name,''),role,is_active`, username, passwordHash, fullName, role).Scan(
		&admin.ID, &admin.Username, &admin.PasswordHash, &admin.FullName, &admin.Role, &admin.IsActive)
	if err != nil {
		return Admin{}, fmt.Errorf("create admin: %w", err)
	}
	return admin, nil
}

func (s *Store) ListAdmins(ctx context.Context) ([]Admin, error) {
	rows, err := s.db.Query(ctx, `SELECT id,username,COALESCE(full_name,''),role,is_active FROM admin_users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Admin, error) {
		var admin Admin
		err := row.Scan(&admin.ID, &admin.Username, &admin.FullName, &admin.Role, &admin.IsActive)
		return admin, err
	})
}

// ChangeAdminPassword atomically invalidates all sessions for the administrator.
func (s *Store) ChangeAdminPassword(ctx context.Context, id, oldHash, newHash string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE admin_users SET password_hash=$3 WHERE id=$1 AND password_hash=$2 AND is_active`,
			id, oldHash, newHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM web_sessions WHERE actor_type='admin' AND actor_id=$1`, id)
		return err
	})
}

func (s *Store) AdminByUsername(ctx context.Context, username string) (Admin, error) {
	var admin Admin
	err := s.db.QueryRow(ctx, `SELECT id,username,password_hash,COALESCE(full_name,''),role,is_active
		FROM admin_users WHERE lower(username)=lower($1)`, username).Scan(
		&admin.ID, &admin.Username, &admin.PasswordHash, &admin.FullName, &admin.Role, &admin.IsActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admin{}, ErrNotFound
	}
	return admin, err
}

func (s *Store) AdminByID(ctx context.Context, id string) (Admin, error) {
	var admin Admin
	err := s.db.QueryRow(ctx, `SELECT id,username,password_hash,COALESCE(full_name,''),role,is_active
		FROM admin_users WHERE id=$1`, id).Scan(&admin.ID, &admin.Username, &admin.PasswordHash, &admin.FullName, &admin.Role, &admin.IsActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return Admin{}, ErrNotFound
	}
	return admin, err
}

func (s *Store) AdminCount(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRow(ctx, `SELECT COUNT(*)::int FROM admin_users`).Scan(&count)
	return count, err
}

func (s *Store) TouchAdminLogin(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `UPDATE admin_users SET last_login_at=NOW() WHERE id=$1`, id)
	return err
}

func (s *Store) CreateUserSession(ctx context.Context, tokenHash []byte, id, ip, userAgent string, ttl time.Duration) error {
	tag, err := s.db.Exec(ctx, `INSERT INTO web_sessions(token_hash,actor_type,actor_id,expires_at,ip_address,user_agent)
		SELECT $1,'user',id,NOW()+$5::interval,NULLIF($3,'')::inet,$4 FROM users
		WHERE id=$2 AND (status='active' OR (status='locked' AND locked_until<=NOW())) FOR SHARE`, tokenHash, id, ip, userAgent, ttl.String())
	if err == nil && tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return err
}

func (s *Store) CreateAdminSession(ctx context.Context, tokenHash []byte, id, verifiedHash, ip, userAgent string, ttl time.Duration) error {
	// Serialize sign-in with password changes, then recheck the hash verified by the caller.
	tag, err := s.db.Exec(ctx, `INSERT INTO web_sessions(token_hash,actor_type,actor_id,expires_at,ip_address,user_agent)
		SELECT $1,'admin',id,NOW()+$6::interval,NULLIF($4,'')::inet,$5 FROM admin_users
		WHERE id=$2 AND password_hash=$3 AND is_active FOR SHARE`,
		tokenHash, id, verifiedHash, ip, userAgent, ttl.String())
	if err == nil && tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return err
}

func (s *Store) SessionByToken(ctx context.Context, tokenHash []byte, actorType string) (Session, error) {
	var session Session
	err := s.db.QueryRow(ctx, `WITH touched AS (
			UPDATE web_sessions SET last_seen_at=NOW()
			WHERE token_hash=$1 AND actor_type=$2 AND expires_at>NOW() AND last_seen_at<NOW()-INTERVAL '5 minutes'
		)
		SELECT id,actor_type,actor_id,expires_at FROM web_sessions WHERE token_hash=$1 AND actor_type=$2 AND expires_at>NOW()`, tokenHash, actorType).Scan(&session.ID, &session.ActorType, &session.ActorID, &session.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	return session, err
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.db.Exec(ctx, `DELETE FROM web_sessions WHERE token_hash=$1`, tokenHash)
	return err
}
