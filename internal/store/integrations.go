package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type IntegrationRecord struct {
	ID         string
	Kind       string
	Name       string
	ConfigJSON string
	SecretRef  string // a reference such as env:NAME, never the secret itself
	Enabled    bool
}

type StatusRecord struct {
	IntegrationID       string
	State               string
	Message             string
	LastOK              time.Time
	LastChecked         time.Time
	ConsecutiveFailures int
}

func (s *Store) UpsertIntegration(ctx context.Context, r IntegrationRecord) error {
	now := ts(time.Now())
	en := 0
	if r.Enabled {
		en = 1
	}
	cfg := r.ConfigJSON
	if cfg == "" {
		cfg = "{}"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO integrations(id,kind,name,config_json,secret_ref,enabled,created_at,updated_at)
VALUES(?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, name=excluded.name, config_json=excluded.config_json,
  secret_ref=excluded.secret_ref, enabled=excluded.enabled, updated_at=excluded.updated_at`,
		r.ID, r.Kind, r.Name, cfg, r.SecretRef, en, now, now)
	if err != nil {
		return fmt.Errorf("save integration %q: %w", r.ID, err)
	}
	return nil
}

func (s *Store) ListIntegrations(ctx context.Context) ([]IntegrationRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,kind,name,config_json,COALESCE(secret_ref,''),enabled FROM integrations ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list integrations: %w", err)
	}
	defer rows.Close()
	var out []IntegrationRecord
	for rows.Next() {
		var r IntegrationRecord
		var en int
		if err := rows.Scan(&r.ID, &r.Kind, &r.Name, &r.ConfigJSON, &r.SecretRef, &en); err != nil {
			return nil, fmt.Errorf("scan integration: %w", err)
		}
		r.Enabled = en != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteIntegration(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM integration_status WHERE integration_id = ?`, id); err != nil {
		return fmt.Errorf("delete status: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM integrations WHERE id = ?`, id); err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}
	return tx.Commit()
}

func (s *Store) SaveStatus(ctx context.Context, r StatusRecord) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO integration_status(integration_id,state,message,last_ok_at,last_checked_at,consecutive_failures)
VALUES(?,?,?,?,?,?)
ON CONFLICT(integration_id) DO UPDATE SET state=excluded.state, message=excluded.message,
  last_ok_at=excluded.last_ok_at, last_checked_at=excluded.last_checked_at,
  consecutive_failures=excluded.consecutive_failures`,
		r.IntegrationID, r.State, r.Message, nullTime(r.LastOK), nullTime(r.LastChecked), r.ConsecutiveFailures)
	if err != nil {
		return fmt.Errorf("save status for %q: %w", r.IntegrationID, err)
	}
	return nil
}

func (s *Store) ListStatuses(ctx context.Context) ([]StatusRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT integration_id,state,COALESCE(message,''),last_ok_at,last_checked_at,consecutive_failures FROM integration_status ORDER BY integration_id`)
	if err != nil {
		return nil, fmt.Errorf("list statuses: %w", err)
	}
	defer rows.Close()
	var out []StatusRecord
	for rows.Next() {
		var r StatusRecord
		var ok, chk sql.NullString
		if err := rows.Scan(&r.IntegrationID, &r.State, &r.Message, &ok, &chk, &r.ConsecutiveFailures); err != nil {
			return nil, fmt.Errorf("scan status: %w", err)
		}
		r.LastOK, r.LastChecked = parseTime(ok), parseTime(chk)
		out = append(out, r)
	}
	return out, rows.Err()
}
