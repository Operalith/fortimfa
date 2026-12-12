package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

const MaxRADIUSGroupBytes = 247

type ADGroupMapping struct {
	ID          string
	ADGroupSID  []byte
	ADGroupName string
	RADIUSGroup string
}

type ADGroupMappingSummary struct {
	SourceID, SourceName, ADGroupName, RADIUSGroup string
}

type ADGroupRegistration struct {
	Registered, Existing, Conflicts int
}

func (s *Store) ListADGroupMappingSummaries(ctx context.Context) ([]ADGroupMappingSummary, error) {
	rows, err := s.db.Query(ctx, `SELECT ds.id,ds.name,m.ad_group_name,m.radius_group
		FROM ad_radius_group_mappings m JOIN directory_sources ds ON ds.id=m.directory_source_id
		ORDER BY ds.name,m.ad_group_name,m.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ADGroupMappingSummary])
}

func (s *Store) ADGroupMappings(ctx context.Context, sourceID string) ([]ADGroupMapping, error) {
	rows, err := s.db.Query(ctx, `SELECT id,ad_group_sid,ad_group_name,radius_group
		FROM ad_radius_group_mappings WHERE directory_source_id=$1 ORDER BY ad_group_name,id`, sourceID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ADGroupMapping])
}

// RegisterADGroupMembers creates a new mapping and its registrations in one transaction,
// or registers the current members of an existing mapping.
func (s *Store) RegisterADGroupMembers(ctx context.Context, source DirectorySource, mapping ADGroupMapping, usernames []string) (ADGroupRegistration, error) {
	var summary ADGroupRegistration
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `SELECT id FROM directory_sources
			WHERE id=$1 AND updated_at=$2 AND type='active_directory' AND is_active FOR SHARE`,
			source.ID, source.UpdatedAt).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDirectoryChanged
		}
		if err != nil {
			return err
		}
		if mapping.ID == "" {
			_, err = tx.Exec(ctx, `INSERT INTO ad_radius_group_mappings(directory_source_id,ad_group_sid,ad_group_name,radius_group)
				VALUES($1,$2,$3,$4)`, source.ID, mapping.ADGroupSID, mapping.ADGroupName, mapping.RADIUSGroup)
		} else {
			err = tx.QueryRow(ctx, `SELECT id FROM ad_radius_group_mappings
				WHERE directory_source_id=$1 AND id=$2 AND ad_group_sid=$3 FOR SHARE`,
				source.ID, mapping.ID, mapping.ADGroupSID).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
		}
		if err != nil || len(usernames) == 0 {
			return err
		}
		// Share the manual registration lock namespace and acquire bulk locks in a stable order.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(key) FROM (
			SELECT DISTINCT hashtextextended(lower(username),0) AS key FROM unnest($1::text[]) AS u(username)
			ORDER BY key
		) locks`, usernames); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `WITH wanted AS (
			SELECT DISTINCT lower(username) AS username FROM unnest($2::text[]) AS u(username)
		), existing AS (
			SELECT w.username,count(*)=1 AND bool_and(u.source_id IS NOT DISTINCT FROM $1::uuid) AS same_source
			FROM wanted w JOIN users u ON lower(u.username)=w.username GROUP BY w.username
		), added AS (
			INSERT INTO users(username,source_id,preferred_channel,sms_enabled)
			SELECT w.username,$1,'totp',false FROM wanted w
			WHERE NOT EXISTS (SELECT 1 FROM existing e WHERE e.username=w.username) RETURNING id
		)
		SELECT (SELECT count(*) FROM added),
			(SELECT count(*) FROM existing WHERE same_source),
			(SELECT count(*) FROM existing WHERE NOT same_source)`,
			source.ID, usernames).Scan(&summary.Registered, &summary.Existing, &summary.Conflicts)
	})
	if err != nil {
		return ADGroupRegistration{}, err
	}
	return summary, nil
}

func (s *Store) UpdateADGroupMapping(ctx context.Context, sourceID, id, previous, next string) error {
	tag, err := s.db.Exec(ctx, `UPDATE ad_radius_group_mappings SET radius_group=$4
		WHERE directory_source_id=$1 AND id=$2 AND radius_group=$3`, sourceID, id, previous, next)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) DeleteADGroupMapping(ctx context.Context, sourceID, id, previous string, by AdminAction) error {
	return s.deleteAsAdmin(ctx, by, "directory.group_mapping.delete", "directory_source", sourceID, func(tx pgx.Tx) (map[string]any, error) {
		var group, radiusGroup string
		err := tx.QueryRow(ctx, `DELETE FROM ad_radius_group_mappings WHERE directory_source_id=$1 AND id=$2 AND radius_group=$3
			RETURNING ad_group_name,radius_group`, sourceID, id, previous).Scan(&group, &radiusGroup)
		return map[string]any{"mapping_id": id, "ad_group": group, "radius_group": radiusGroup}, err
	})
}
