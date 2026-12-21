// Package integrations is the provider framework: every external system
// (Prometheus, Loki, registries, ...) sits behind the Provider interface, is
// health-checked on its own, and can fail without affecting the platform.
package integrations

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type State string

const (
	NotConfigured State = "not_configured"
	Connecting    State = "connecting"
	Healthy       State = "healthy"
	Degraded      State = "degraded"
	Failed        State = "failed"
)

// ErrNotConfigured is returned (wrapped) by Configure when required settings are missing.
var ErrNotConfigured = errors.New("not configured")

type Health struct {
	State   State
	Message string
	Latency time.Duration
}

type PermissionCheck struct {
	Name    string
	Allowed bool
	Detail  string
}

type SyncResult struct {
	At    time.Time
	Items int
}

// SecretResolver turns a reference such as env:NAME or file:PATH into a value.
type SecretResolver interface {
	Resolve(ref string) (string, error)
}

type Provider interface {
	Kind() string
	Configure(cfg map[string]any, secrets SecretResolver) error
	Health(ctx context.Context) Health
	ValidatePermissions(ctx context.Context) []PermissionCheck
	Sync(ctx context.Context) (SyncResult, error)
	Close() error
}

type Factory func() Provider

type Registry struct {
	mu sync.RWMutex
	f  map[string]Factory
}

func NewRegistry() *Registry { return &Registry{f: map[string]Factory{}} }

func (r *Registry) Register(kind string, f Factory) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.f[kind] = f
}

func (r *Registry) New(kind string) (Provider, error) {
	r.mu.RLock()
	f, ok := r.f[kind]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupported integration kind %q", kind)
	}
	return f(), nil
}

func (r *Registry) Kinds() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.f))
	for k := range r.f {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RegisterBuiltins registers the providers that ship with Shipernetes.
func RegisterBuiltins(r *Registry) {
	r.Register("http-health", newHTTPHealth)
}

// EnvFileResolver resolves env:NAME and file:PATH references.
// Error messages never contain secret values.
type EnvFileResolver struct{}

func (EnvFileResolver) Resolve(ref string) (string, error) {
	switch {
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		v, ok := os.LookupEnv(name)
		if !ok || v == "" {
			return "", fmt.Errorf("environment variable %q is not set", name)
		}
		return v, nil
	case strings.HasPrefix(ref, "file:"):
		path := strings.TrimPrefix(ref, "file:")
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("cannot read secret file %q", path)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	default:
		return "", errors.New("unsupported secret reference (use env:NAME or file:PATH)")
	}
}
