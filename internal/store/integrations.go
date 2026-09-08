package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

func (s *Store) DirectorySourceByID(ctx context.Context, id string) (DirectorySource, error) {
	var source DirectorySource
	err := s.db.QueryRow(ctx, `SELECT id,name,type,host,port,COALESCE(base_dn,''),COALESCE(bind_dn,''),
		COALESCE(bind_password_ciphertext,''),COALESCE(user_search_filter,''),tls_mode,COALESCE(ca_certificate_pem,''),
		connect_timeout_seconds,is_active FROM directory_sources WHERE id=$1`, id).Scan(
		&source.ID, &source.Name, &source.Type, &source.Host, &source.Port, &source.BaseDN, &source.BindDN,
		&source.BindPasswordCiphertext, &source.UserSearchFilter, &source.TLSMode, &source.CACertificatePEM,
		&source.ConnectTimeoutSeconds, &source.IsActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return source, ErrNotFound
	}
	return source, err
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

func (s *Store) ListRadiusClients(ctx context.Context) ([]RadiusClient, error) {
	rows, err := s.db.Query(ctx, `SELECT id,name,host(ip_address),COALESCE(description,''),COALESCE(shared_secret_ciphertext,''),is_active
		FROM radius_clients ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []RadiusClient
	for rows.Next() {
		var client RadiusClient
		if err := rows.Scan(&client.ID, &client.Name, &client.IPAddress, &client.Description, &client.SharedSecretCiphertext, &client.IsActive); err != nil {
			return nil, err
		}
		clients = append(clients, client)
	}
	return clients, rows.Err()
}

func (s *Store) RecordAuthEvent(ctx context.Context, userID, username, source, primary, second, result, reason, ip, radiusID string, latencyMS int) error {
	_, err := s.db.Exec(ctx, `INSERT INTO authentication_events
		(user_id,username,source,primary_method,second_factor,result,reason,source_ip,radius_client_id,latency_ms)
		VALUES(NULLIF($1,'')::uuid,$2,$3,NULLIF($4,''),NULLIF($5,''),$6,$7,NULLIF($8,'')::inet,NULLIF($9,'')::uuid,$10)`,
		userID, username, source, primary, second, result, reason, ip, radiusID, latencyMS)
	return err
}

func (s *Store) ListAuthEvents(ctx context.Context, userID string, limit int) ([]AuthEvent, error) {
	rows, err := s.db.Query(ctx, `SELECT id,username,source,COALESCE(second_factor,''),result,reason,COALESCE(host(source_ip),''),latency_ms,created_at
		FROM authentication_events WHERE ($1='' OR user_id=$1::uuid) ORDER BY created_at DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []AuthEvent
	for rows.Next() {
		var event AuthEvent
		if err := rows.Scan(&event.ID, &event.Username, &event.Source, &event.SecondFactor, &event.Result, &event.Reason, &event.SourceIP, &event.LatencyMS, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
