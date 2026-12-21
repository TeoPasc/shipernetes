package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("default config should be valid: %v", err)
	}
}

func TestAuthNoneRequiresLoopback(t *testing.T) {
	c := Default()
	c.Server.Addr = ":8080"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback error, got %v", err)
	}
	c.Server.Addr = "0.0.0.0:8080"
	if err := c.Validate(); err == nil {
		t.Fatal("0.0.0.0 must be rejected with auth none")
	}
	c.Server.Addr = "localhost:9000"
	if err := c.Validate(); err != nil {
		t.Fatalf("localhost should be allowed: %v", err)
	}
}

func TestOIDCNeedsSettings(t *testing.T) {
	c := Default()
	c.Auth.Mode = "oidc"
	if err := c.Validate(); err == nil {
		t.Fatal("oidc without settings must fail")
	}
	c.Auth.OIDC = OIDCConfig{Issuer: "https://idp", ClientID: "x", ClientSecretRef: "env:S", RedirectURL: "http://localhost/cb"}
	if err := c.Validate(); err == nil {
		t.Fatal("oidc without a bootstrap admin must fail")
	}
	c.Auth.BootstrapAdmins = []string{"admin@example.com"}
	c.Auth.OIDC.RedirectURL = "http://shipernetes.example.com/cb"
	if err := c.Validate(); err == nil {
		t.Fatal("a non-local http redirect URL must fail")
	}
	c.Auth.OIDC.RedirectURL = "https://shipernetes.example.com/auth/callback"
	c.Server.Addr = "0.0.0.0:8080"
	if err := c.Validate(); err != nil {
		t.Fatalf("complete oidc config should pass: %v", err)
	}
	c.Auth.SessionHours = 0
	if err := c.Validate(); err == nil {
		t.Fatal("session length of zero must fail")
	}
	c.Auth.SessionHours = 8
	if err := c.Validate(); err != nil {
		t.Fatalf("complete oidc config should pass: %v", err)
	}
}

func TestClusterAndIntegrationValidation(t *testing.T) {
	c := Default()
	c.Clusters = []ClusterConfig{{Name: "a"}, {Name: "a"}}
	if err := c.Validate(); err == nil {
		t.Fatal("duplicate cluster must fail")
	}
	c.Clusters = []ClusterConfig{{Name: "a", Environment: "moon"}}
	if err := c.Validate(); err == nil {
		t.Fatal("bad environment must fail")
	}
	c.Clusters = nil
	c.Integrations = []IntegrationConfig{{ID: "x"}}
	if err := c.Validate(); err == nil {
		t.Fatal("integration without kind must fail")
	}
}

func TestLoadMergesDefaultsAndEnv(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	body := "clusters:\n  - name: dev\n    environment: development\nintegrations:\n  - id: prom\n    kind: http-health\n    config:\n      url: http://localhost:9090/-/ready\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIPERNETES_DB", filepath.Join(dir, "x.db"))
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Addr != "127.0.0.1:8080" {
		t.Fatalf("default addr lost: %q", c.Server.Addr)
	}
	if len(c.Clusters) != 1 || c.Clusters[0].Name != "dev" {
		t.Fatalf("clusters not loaded: %+v", c.Clusters)
	}
	if c.Store.Path != filepath.Join(dir, "x.db") {
		t.Fatalf("env override not applied: %q", c.Store.Path)
	}
	if got, _ := c.Integrations[0].Config["url"].(string); got != "http://localhost:9090/-/ready" {
		t.Fatalf("integration config not loaded: %+v", c.Integrations[0].Config)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("missing file must fail")
	}
}
