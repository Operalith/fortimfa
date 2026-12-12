package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var (
	ErrDirectoryHasUsers = errors.New("LDAP source has registered users")
	ErrDeleteOwnAdmin    = errors.New("cannot delete your own administrator account")
	ErrDeleteAdminActor  = errors.New("an active super administrator is required")
)

type AdminAction struct {
	ActorID string
	IP      string
}

func (s *Store) deleteAsAdmin(ctx context.Context, by AdminAction, action, targetType, targetID string,
	remove func(pgx.Tx) (map[string]any, error)) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		details, err := remove(tx)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return writeAudit(ctx, tx.Exec, "admin", by.ActorID, action, targetType, targetID, "success", by.IP, details)
	})
}

func (s *Store) DeleteUser(ctx context.Context, id string, by AdminAction) error {
	return s.deleteAsAdmin(ctx, by, "user.delete", "user", id, func(tx pgx.Tx) (map[string]any, error) {
		var username string
		if err := tx.QueryRow(ctx, `DELETE FROM users WHERE id=$1 RETURNING username`, id).Scan(&username); err != nil {
			return nil, err
		}
		_, err := tx.Exec(ctx, `DELETE FROM web_sessions WHERE actor_type='user' AND actor_id=$1`, id)
		return map[string]any{"username": username}, err
	})
}

func (s *Store) DeleteLDAPSource(ctx context.Context, source DirectorySource, by AdminAction) error {
	return s.deleteAsAdmin(ctx, by, "directory.delete", "directory_source", source.ID, func(tx pgx.Tx) (map[string]any, error) {
		// Freeze new registrations while checking for users. Deleting a source
		// with users would otherwise turn their source_id into NULL.
		var name string
		err := tx.QueryRow(ctx, `SELECT name FROM directory_sources
			WHERE id=$1 AND updated_at=$2 AND type='active_directory' FOR UPDATE`, source.ID, source.UpdatedAt).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrDirectoryChanged
		}
		if err != nil {
			return nil, err
		}
		var hasUsers bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE source_id=$1)`, source.ID).Scan(&hasUsers); err != nil {
			return nil, err
		}
		if hasUsers {
			return nil, ErrDirectoryHasUsers
		}
		_, err = tx.Exec(ctx, `DELETE FROM directory_sources WHERE id=$1`, source.ID)
		return map[string]any{"name": name}, err
	})
}

func (s *Store) DeleteRadiusClient(ctx context.Context, client RadiusClient, by AdminAction) error {
	return s.deleteAsAdmin(ctx, by, "radius_client.delete", "radius_client", client.ID, func(tx pgx.Tx) (map[string]any, error) {
		var name, ip string
		err := tx.QueryRow(ctx, `DELETE FROM radius_clients WHERE id=$1 AND updated_at=$2 RETURNING name,host(ip_address)`,
			client.ID, client.UpdatedAt).Scan(&name, &ip)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrRadiusClientChanged
		}
		return map[string]any{"name": name, "ip": ip}, err
	})
}

func (s *Store) DeleteAdmin(ctx context.Context, id string, by AdminAction) error {
	if id == by.ActorID {
		return ErrDeleteOwnAdmin
	}
	return s.deleteAsAdmin(ctx, by, "admin.delete", "admin", id, func(tx pgx.Tx) (map[string]any, error) {
		// Lock both rows in UUID order so concurrent deletions cannot remove
		// both administrators or deadlock when each targets the other.
		if _, err := tx.Exec(ctx, `SELECT id FROM admin_users WHERE id IN ($1,$2) ORDER BY id FOR UPDATE`, by.ActorID, id); err != nil {
			return nil, err
		}
		var activeSuperAdmin bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM admin_users WHERE id=$1 AND role='super_admin' AND is_active)`,
			by.ActorID).Scan(&activeSuperAdmin); err != nil {
			return nil, err
		}
		if !activeSuperAdmin {
			return nil, ErrDeleteAdminActor
		}
		var username, role string
		if err := tx.QueryRow(ctx, `DELETE FROM admin_users WHERE id=$1 AND id<>$2 RETURNING username,role`,
			id, by.ActorID).Scan(&username, &role); err != nil {
			return nil, err
		}
		_, err := tx.Exec(ctx, `DELETE FROM web_sessions WHERE actor_type='admin' AND actor_id=$1`, id)
		return map[string]any{"username": username, "role": role}, err
	})
}
