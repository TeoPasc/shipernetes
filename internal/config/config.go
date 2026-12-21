// Package config loads and validates the Shipernetes configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server       ServerConfig        `yaml:"server"`
	Store        StoreConfig         `yaml:"store"`
	Auth         AuthConfig          `yaml:"auth"`
	Clusters     []ClusterConfig     `yaml:"clusters"`
	Integrations []IntegrationConfig `yaml:"integrations"`
}

type ServerConfig struct {
	Addr string `yaml:"addr"`
}

type StoreConfig struct {
	Driver string `yaml:"driver"`
	Path   string `yaml:"path"`
}

type AuthConfig struct {
	Mode            string     `yaml:"mode"` // none | oidc
	OIDC            OIDCConfig `yaml:"oidc"`
	BootstrapAdmins []string   `yaml:"bootstrapAdmins"` // verified emails that receive the global admin role at sign-in
	SessionHours    int        `yaml:"sessionHours"`
}

type OIDCConfig struct {
	Issuer          string `yaml:"issuer"`
	ClientID        string `yaml:"clientId"`
	ClientSecretRef string `yaml:"clientSecretRef"`
	RedirectURL     string `yaml:"redirectUrl"`
}

type ClusterConfig struct {
	Name        string `yaml:"name"`
	Kubeconfig  string `yaml:"kubeconfig"`
	Context     string `yaml:"context"`
	Environment string `yaml:"environment"`
}

// IntegrationConfig seeds an integration at startup. Secrets are referenced
// (env:NAME or file:PATH), never written inline.
type IntegrationConfig struct {
	ID        string         `yaml:"id"`
	Kind      string         `yaml:"kind"`
	Name      string         `yaml:"name"`
	Config    map[string]any `yaml:"config"`
	SecretRef string         `yaml:"secretRef"`
}

func Default() Config {
	return Config{
		Server: ServerConfig{Addr: "127.0.0.1:8080"},
		Store:  StoreConfig{Driver: "sqlite", Path: "data/shipernetes.db"},
		Auth:   AuthConfig{Mode: "none", SessionHours: 8},
	}
}

// Load reads the YAML file at path (if not empty) over the defaults, applies
// environment overrides and validates the result.
func Load(path string) (Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config: %w", err)
		}
		if err := yaml.Unmarshal(b, &c); err != nil {
			return Config{}, fmt.Errorf("parse config: %w", err)
		}
	}
	if v := os.Getenv("SHIPERNETES_ADDR"); v != "" {
		c.Server.Addr = v
	}
	if v := os.Getenv("SHIPERNETES_DB"); v != "" {
		c.Store.Path = v
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) Validate() error {
	var errs []error
	if strings.TrimSpace(c.Server.Addr) == "" {
		errs = append(errs, errors.New("server.addr is required"))
	}
	if c.Store.Driver != "sqlite" {
		errs = append(errs, fmt.Errorf("store.driver %q is not supported (only sqlite)", c.Store.Driver))
	}
	if strings.TrimSpace(c.Store.Path) == "" {
		errs = append(errs, errors.New("store.path is required"))
	}
	if c.Auth.SessionHours < 1 || c.Auth.SessionHours > 168 {
		errs = append(errs, errors.New("auth.sessionHours must be between 1 and 168"))
	}
	switch c.Auth.Mode {
	case "none":
		if !isLoopback(c.Server.Addr) {
			errs = append(errs, errors.New("auth.mode none is only allowed on a loopback address such as 127.0.0.1:8080"))
		}
	case "oidc":
		o := c.Auth.OIDC
		if o.Issuer == "" || o.ClientID == "" || o.ClientSecretRef == "" || o.RedirectURL == "" {
			errs = append(errs, errors.New("auth.oidc needs issuer, clientId, clientSecretRef and redirectUrl"))
		} else if u, err := url.Parse(o.RedirectURL); err != nil || u.Host == "" {
			errs = append(errs, errors.New("auth.oidc.redirectUrl must be a full URL"))
		} else if u.Scheme != "https" && !hostIsLoopback(u.Hostname()) {
			errs = append(errs, errors.New("auth.oidc.redirectUrl must use https unless it points to localhost"))
		}
		if len(c.Auth.BootstrapAdmins) == 0 {
			errs = append(errs, errors.New("auth.bootstrapAdmins needs at least one email so someone can administer the platform"))
		}
	default:
		errs = append(errs, fmt.Errorf("auth.mode %q must be none or oidc", c.Auth.Mode))
	}
	seen := map[string]bool{}
	for i, cl := range c.Clusters {
		if strings.TrimSpace(cl.Name) == "" {
			errs = append(errs, fmt.Errorf("clusters[%d].name is required", i))
			continue
		}
		if seen[cl.Name] {
			errs = append(errs, fmt.Errorf("cluster %q is defined more than once", cl.Name))
		}
		seen[cl.Name] = true
		switch cl.Environment {
		case "", "development", "staging", "production":
		default:
			errs = append(errs, fmt.Errorf("cluster %q: environment must be development, staging or production", cl.Name))
		}
	}
	ids := map[string]bool{}
	for i, ic := range c.Integrations {
		if ic.ID == "" || ic.Kind == "" {
			errs = append(errs, fmt.Errorf("integrations[%d] needs id and kind", i))
			continue
		}
		if ids[ic.ID] {
			errs = append(errs, fmt.Errorf("integration %q is defined more than once", ic.ID))
		}
		ids[ic.ID] = true
	}
	return errors.Join(errs...)
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return hostIsLoopback(host)
}

func hostIsLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
