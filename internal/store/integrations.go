package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var ErrDirectoryChanged = errors.New("directory settings changed, reload and retry")

const directorySelect = `SELECT id,name,type,host,secondary_host,port,COALESCE(base_dn,''),COALESCE(bind_dn,''),
	COALESCE(bind_password_ciphertext,''),COALESCE(user_search_filter,''),tls_mode,COALESCE(ca_certificate_pem,''),
	connect_timeout_seconds,is_active,updated_at FROM directory_sources`

func scanDirectory(row pgx.Row) (DirectorySource, error) {
	var source DirectorySource
	err := row.Scan(
		&source.ID, &source.Name, &source.Type, &source.Host, &source.SecondaryHost, &source.Port, &source.BaseDN, &source.BindDN,
		&source.BindPasswordCiphertext, &source.UserSearchFilter, &source.TLSMode, &source.CACertificatePEM,
		&source.ConnectTimeoutSeconds, &source.IsActive, &source.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return source, ErrNotFound
	}
	return source, err
}

func (s *Store) DirectorySourceByID(ctx context.Context, id string) (DirectorySource, error) {
	return scanDirectory(s.db.QueryRow(ctx, directorySelect+` WHERE id=$1`, id))
}

func (s *Store) ListADSources(ctx context.Context) ([]DirectorySource, error) {
	rows, err := s.db.Query(ctx, `SELECT id,name,host,secondary_host,port,tls_mode,is_active,updated_at
		FROM directory_sources WHERE type='active_directory' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (DirectorySource, error) {
		var source DirectorySource
		err := row.Scan(&source.ID, &source.Name, &source.Host, &source.SecondaryHost, &source.Port, &source.TLSMode, &source.IsActive, &source.UpdatedAt)
		return source, err
	})
}

func (s *Store) CreateLDAPSource(ctx context.Context, source DirectorySource) (string, error) {
	var id string
	err := s.db.QueryRow(ctx, `INSERT INTO directory_sources
		(name,type,host,port,base_dn,bind_dn,bind_password_ciphertext,ca_certificate_pem,tls_mode,secondary_host)
		VALUES($1,'active_directory',$2,$3,$4,$5,$6,NULLIF($7,''),$8,$9) RETURNING id`,
		source.Name, source.Host, source.Port, source.BaseDN, source.BindDN,
		source.BindPasswordCiphertext, source.CACertificatePEM, source.TLSMode, source.SecondaryHost).Scan(&id)
	return id, err
}

func (s *Store) UpdateLDAPSource(ctx context.Context, source DirectorySource) error {
	tag, err := s.db.Exec(ctx, `UPDATE directory_sources SET name=$3,host=$4,port=$5,base_dn=$6,bind_dn=$7,
		bind_password_ciphertext=$8,ca_certificate_pem=NULLIF($9,''),tls_mode=$10,secondary_host=$11
		WHERE id=$1 AND updated_at=$2 AND type='active_directory'`,
		source.ID, source.UpdatedAt, source.Name, source.Host, source.Port, source.BaseDN, source.BindDN,
		source.BindPasswordCiphertext, source.CACertificatePEM, source.TLSMode, source.SecondaryHost)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrDirectoryChanged
	}
	return err
}

func (s *Store) AddLDAPUser(ctx context.Context, sourceName, username string) error {
	source, err := scanDirectory(s.db.QueryRow(ctx, directorySelect+` WHERE name=$1 AND type='active_directory' AND is_active`, sourceName))
	if err != nil {
		return err
	}
	_, err = s.RegisterLDAPUser(ctx, source, username)
	return err
}

func (s *Store) RegisterLDAPUser(ctx context.Context, source DirectorySource, username string) (string, error) {
	var id string
	err := s.createUser(ctx, username, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO users (username,source_id,preferred_channel,sms_enabled)
			SELECT lower($1),id,'totp',false FROM directory_sources
			 WHERE id=$2 AND updated_at=$3 AND type='active_directory' AND is_active FOR SHARE
			RETURNING id`, username, source.ID, source.UpdatedAt).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDirectoryChanged
		}
		return err
	})
	return id, err
}

func (s *Store) CreateRadiusClient(ctx context.Context, name, ip, description, encryptedSecret string) (RadiusClient, error) {
	var client RadiusClient
	err := s.db.QueryRow(ctx, `INSERT INTO radius_clients(name,ip_address,shared_secret,shared_secret_ciphertext,description)
		VALUES($1,$2::inet,'',$3,NULLIF($4,'')) RETURNING id,name,host(ip_address),COALESCE(description,''),shared_secret_ciphertext,is_active`,
		name, ip, encryptedSecret, description).Scan(&client.ID, &client.Name, &client.IPAddress, &client.Description, &client.SharedSecretCiphertext, &client.IsActive)
	return client, err
}

func (s *Store) RadiusClientByIP(ctx context.Context, ip string) (RadiusClient, error) {
	var client RadiusClient
	err := s.db.QueryRow(ctx, `SELECT id,name,host(ip_address),COALESCE(description,''),COALESCE(shared_secret_ciphertext,''),is_active
		FROM radius_clients WHERE ip_address=$1::inet AND is_active=true`, ip).Scan(
		&client.ID, &client.Name, &client.IPAddress, &client.Description, &client.SharedSecretCiphertext, &client.IsActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return client, ErrNotFound
	}
	return client, err
}

func (s *Store) RadiusClientByID(ctx context.Context, id string) (RadiusClient, error) {
	var client RadiusClient
	err := s.db.QueryRow(ctx, `SELECT id,name,host(ip_address),COALESCE(description,''),is_active,updated_at
		FROM radius_clients WHERE id=$1`, id).Scan(
		&client.ID, &client.Name, &client.IPAddress, &client.Description, &client.IsActive, &client.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return client, ErrNotFound
	}
	return client, err
}

var ErrRadiusClientChanged = errors.New("RADIUS client changed, reload and retry")

func (s *Store) UpdateRadiusClient(ctx context.Context, client RadiusClient, encryptedSecret string) error {
	tag, err := s.db.Exec(ctx, `UPDATE radius_clients SET name=$3,ip_address=$4::inet,description=NULLIF($5,''),
		shared_secret_ciphertext=COALESCE(NULLIF($6,''),shared_secret_ciphertext)
		WHERE id=$1 AND updated_at=$2`, client.ID, client.UpdatedAt, client.Name, client.IPAddress, client.Description, encryptedSecret)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrRadiusClientChanged
	}
	return err
}

func (s *Store) ListRadiusClients(ctx context.Context) ([]RadiusClient, error) {
	rows, err := s.db.Query(ctx, `SELECT id,name,host(ip_address),COALESCE(description,''),is_active,updated_at
		FROM radius_clients ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []RadiusClient
	for rows.Next() {
		var client RadiusClient
		if err := rows.Scan(&client.ID, &client.Name, &client.IPAddress, &client.Description, &client.IsActive, &client.UpdatedAt); err != nil {
			return nil, err
		}
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

func (s *Store) RecordAuthEvent(ctx context.Context, userID, username, source, primary, second, result, reason, ip, radiusID, radiusUserIP string, latencyMS int) error {
	_, err := s.db.Exec(ctx, `INSERT INTO authentication_events
		(user_id,username,source,primary_method,second_factor,result,reason,source_ip,radius_client_id,radius_user_ip,latency_ms)
		VALUES(NULLIF($1,'')::uuid,$2,$3,NULLIF($4,''),NULLIF($5,''),$6,$7,NULLIF($8,'')::inet,NULLIF($9,'')::uuid,NULLIF($10,'')::inet,$11)`,
		userID, username, source, primary, second, result, reason, ip, radiusID, radiusUserIP, latencyMS)
	return err
}

func (s *Store) ListAuthEvents(ctx context.Context, userID string, limit int, offset int64) ([]AuthEvent, error) {
	rows, err := s.db.Query(ctx, `SELECT id,username,source,COALESCE(second_factor,''),result,reason,
		COALESCE(host(source_ip),''),COALESCE(host(radius_user_ip),''),latency_ms,created_at
		FROM authentication_events WHERE ($1='' OR user_id=$1::uuid) ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`, userID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []AuthEvent
	for rows.Next() {
		var event AuthEvent
		if err := rows.Scan(&event.ID, &event.Username, &event.Source, &event.SecondFactor, &event.Result, &event.Reason,
			&event.SourceIP, &event.RadiusUserIP, &event.LatencyMS, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
