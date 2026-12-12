package store

import (
	"context"
	"time"
	_ "time/tzdata"

	"github.com/jackc/pgx/v5"
)

func (s *Store) LogLocation(ctx context.Context) (*time.Location, error) {
	var name string
	err := s.db.QueryRow(ctx, `SELECT COALESCE((SELECT time_zone FROM log_settings WHERE singleton), 'UTC')`).Scan(&name)
	if err != nil {
		return nil, err
	}
	return time.LoadLocation(name)
}

func (s *Store) SetLogTimeZone(ctx context.Context, name string, actor AdminAction) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO log_settings (time_zone) VALUES ($1)
			ON CONFLICT (singleton) DO UPDATE SET time_zone=EXCLUDED.time_zone`, name)
		if err != nil {
			return err
		}
		return writeAudit(ctx, tx.Exec, "admin", actor.ActorID, "log_settings.update",
			"log_settings", "", "success", actor.IP, map[string]any{"time_zone": name})
	})
}
