package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigrationsApplyTwice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopening must not re-run migrations: %v", err)
	}
	defer s2.Close()
	var n int
	if err := s2.DB().QueryRow(`SELECT COUNT(1) FROM schema_migrations`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("expected one recorded migration, got %d (%v)", n, err)
	}
}

func TestIntegrationLifecycle(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	r := IntegrationRecord{ID: "prom", Kind: "http-health", Name: "Prometheus", ConfigJSON: `{"url":"http://x"}`, SecretRef: "env:T", Enabled: true}
	if err := s.UpsertIntegration(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.Name = "Prometheus prod"
	if err := s.UpsertIntegration(ctx, r); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListIntegrations(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "Prometheus prod" || list[0].SecretRef != "env:T" || !list[0].Enabled {
		t.Fatalf("unexpected list: %+v (%v)", list, err)
	}
	now := time.Now().UTC()
	if err := s.SaveStatus(ctx, StatusRecord{IntegrationID: "prom", State: "healthy", Message: "HTTP 200", LastOK: now, LastChecked: now}); err != nil {
		t.Fatal(err)
	}
	st, err := s.ListStatuses(ctx)
	if err != nil || len(st) != 1 || st[0].State != "healthy" || st[0].LastOK.IsZero() {
		t.Fatalf("unexpected statuses: %+v (%v)", st, err)
	}
	if err := s.DeleteIntegration(ctx, "prom"); err != nil {
		t.Fatal(err)
	}
	list, _ = s.ListIntegrations(ctx)
	st, _ = s.ListStatuses(ctx)
	if len(list) != 0 || len(st) != 0 {
		t.Fatal("delete must remove the integration and its status")
	}
}

func TestStatusNeedsIntegration(t *testing.T) {
	s := open(t)
	if err := s.SaveStatus(context.Background(), StatusRecord{IntegrationID: "ghost", State: "healthy"}); err == nil {
		t.Fatal("foreign key should reject a status for an unknown integration")
	}
}

func TestPing(t *testing.T) {
	if err := open(t).Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
}
