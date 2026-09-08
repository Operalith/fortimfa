package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Store) CreateAdmin(ctx context.Context, username, passwordHash, fullName string) (Admin, error) {
	var admin Admin
	err := s.db.QueryRow(ctx, `INSERT INTO admin_users(username,password_hash,full_name,role)
		VALUES(lower($1),$2,NULLIF($3,''),'super_admin')
		RETURNING id,username,password_hash,COALESCE(full_name,''),role,is_active`, username, passwordHash, fullName).Scan(
		&admin.ID, &admin.Username, &admin.PasswordHash, &admin.FullName, &admin.Role, &admin.IsActive)
	if err != nil {
		return Admin{}, fmt.Errorf("create admin: %w", err)
	}
	return admin, nil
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

func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, actorType, actorID, ip, userAgent string, ttl time.Duration) (Session, error) {
	var session Session
	err := s.db.QueryRow(ctx, `INSERT INTO web_sessions(token_hash,actor_type,actor_id,expires_at,ip_address,user_agent)
		VALUES($1,$2,$3,NOW()+$4::interval,NULLIF($5,'')::inet,NULLIF($6,'')) RETURNING id,actor_type,actor_id,expires_at`,
		tokenHash, actorType, actorID, ttl.String(), ip, userAgent).Scan(&session.ID, &session.ActorType, &session.ActorID, &session.ExpiresAt)
	return session, err
}

func (s *Store) SessionByToken(ctx context.Context, tokenHash []byte, actorType string) (Session, error) {
	var session Session
	err := s.db.QueryRow(ctx, `UPDATE web_sessions SET last_seen_at=NOW() WHERE token_hash=$1 AND actor_type=$2 AND expires_at>NOW()
		RETURNING id,actor_type,actor_id,expires_at`, tokenHash, actorType).Scan(&session.ID, &session.ActorType, &session.ActorID, &session.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	return session, err
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.db.Exec(ctx, `DELETE FROM web_sessions WHERE token_hash=$1`, tokenHash)
	return err
}
