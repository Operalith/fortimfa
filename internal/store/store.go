package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	db *pgxpool.Pool
}

func New(db *pgxpool.Pool) *Store { return &Store{db: db} }

func (s *Store) Audit(ctx context.Context, actorType, actorID, action, targetType, targetID, result, ip string, details map[string]any) error {
	return writeAudit(ctx, s.db.Exec, actorType, actorID, action, targetType, targetID, result, ip, details)
}

func writeAudit(ctx context.Context, exec func(context.Context, string, ...any) (pgconn.CommandTag, error),
	actorType, actorID, action, targetType, targetID, result, ip string, details map[string]any) error {
	data, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("marshal audit details: %w", err)
	}
	_, err = exec(ctx, `INSERT INTO audit_logs
		(actor_type, actor_id, action, target_type, target_id, result, ip_address, details)
		VALUES ($1, NULLIF($2,'')::uuid, $3, NULLIF($4,''), NULLIF($5,'')::uuid, $6, NULLIF($7,'')::inet, $8)`,
		actorType, actorID, action, targetType, targetID, result, ip, data)
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
}

func (s *Store) ListAudit(ctx context.Context, limit int, offset int64) ([]AuditEvent, error) {
	rows, err := s.db.Query(ctx, `SELECT id, actor_type, action, COALESCE(target_type,''), result,
		COALESCE(host(ip_address),''), created_at FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []AuditEvent
	for rows.Next() {
		var event AuditEvent
		if err := rows.Scan(&event.ID, &event.ActorType, &event.Action, &event.TargetType, &event.Result, &event.IPAddress, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
