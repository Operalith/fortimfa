package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

const MaxRADIUSGroupBytes = 247

type ADGroupMapping struct {
	ID          string
	ADGroupSID  []byte
	ADGroupName string
	RADIUSGroup string
}

func (s *Store) ADGroupMappings(ctx context.Context, sourceID string) ([]ADGroupMapping, error) {
	rows, err := s.db.Query(ctx, `SELECT id,ad_group_sid,ad_group_name,radius_group
		FROM ad_radius_group_mappings WHERE directory_source_id=$1 ORDER BY ad_group_name,id`, sourceID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ADGroupMapping])
}

func (s *Store) CreateADGroupMapping(ctx context.Context, sourceID string, mapping ADGroupMapping) (string, error) {
	var id string
	err := s.db.QueryRow(ctx, `INSERT INTO ad_radius_group_mappings(directory_source_id,ad_group_sid,ad_group_name,radius_group)
		VALUES($1,$2,$3,$4) RETURNING id`, sourceID, mapping.ADGroupSID, mapping.ADGroupName, mapping.RADIUSGroup).Scan(&id)
	return id, err
}

func (s *Store) UpdateADGroupMapping(ctx context.Context, sourceID, id, previous, next string) error {
	tag, err := s.db.Exec(ctx, `UPDATE ad_radius_group_mappings SET radius_group=$4
		WHERE directory_source_id=$1 AND id=$2 AND radius_group=$3`, sourceID, id, previous, next)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) DeleteADGroupMapping(ctx context.Context, sourceID, id string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM ad_radius_group_mappings WHERE directory_source_id=$1 AND id=$2`, sourceID, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
