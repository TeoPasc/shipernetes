package integrations

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

type fake struct {
	health func(ctx context.Context) Health
	cfgErr error
}

func (f *fake) Kind() string                                          { return "fake" }
func (f *fake) Configure(map[string]any, SecretResolver) error        { return f.cfgErr }
func (f *fake) Health(ctx context.Context) Health                     { return f.health(ctx) }
func (f *fake) ValidatePermissions(context.Context) []PermissionCheck { return nil }
func (f *fake) Sync(context.Context) (SyncResult, error)              { return SyncResult{}, nil }
func (f *fake) Close() error                                          { return nil }

type env struct {
	m   *Manager
	reg *Registry
	now time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	e := &env{reg: NewRegistry(), now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	e.m = NewManager(s, e.reg, EnvFileResolver{}, Options{
		CheckTimeout: 50 * time.Millisecond, FailureThreshold: 2, OpenFor: 10 * time.Second,
		Now: func() time.Time { return e.now },
	})
	return e
}

func (e *env) add(t *testing.T, id, kind string) {
	t.Helper()
	if err := e.m.Add(context.Background(), store.IntegrationRecord{ID: id, Kind: kind, Name: id, ConfigJSON: "{}", Enabled: true}); err != nil {
		t.Fatal(err)
	}
}

func status(e *env, id string) Status {
	for _, s := range e.m.Statuses() {
		if s.ID == id {
			return s
		}
	}
	return Status{}
}

func TestFailuresAreIsolated(t *testing.T) {
	e := newEnv(t)
	e.reg.Register("ok", func() Provider { return &fake{health: func(context.Context) Health { return Health{State: Healthy, Message: "fine"} }} })
	e.reg.Register("bad", func() Provider { return &fake{health: func(context.Context) Health { return Health{State: Failed, Message: "down"} }} })
	e.reg.Register("slow", func() Provider {
		return &fake{health: func(context.Context) Health { time.Sleep(500 * time.Millisecond); return Health{State: Healthy} }}
	})
	e.reg.Register("panic", func() Provider { return &fake{health: func(context.Context) Health { panic("boom") }} })
	for _, k := range []string{"ok", "bad", "slow", "panic"} {
		e.add(t, k, k)
	}
	e.m.CheckAll(context.Background())

	if s := status(e, "ok"); s.State != Healthy {
		t.Fatalf("healthy integration was affected by others: %+v", s)
	}
	if s := status(e, "bad"); s.State != Failed {
		t.Fatalf("bad should be failed: %+v", s)
	}
	if s := status(e, "slow"); s.State != Failed || !strings.Contains(s.Message, "timed out") {
		t.Fatalf("slow should time out: %+v", s)
	}
	if s := status(e, "panic"); s.State != Failed || !strings.Contains(s.Message, "panicked") {
		t.Fatalf("panic should be contained: %+v", s)
	}
}

func TestCircuitBreakerOpensAndRecovers(t *testing.T) {
	e := newEnv(t)
	var calls int32
	var healthy atomic.Bool
	e.reg.Register("flaky", func() Provider {
		return &fake{health: func(context.Context) Health {
			atomic.AddInt32(&calls, 1)
			if healthy.Load() {
				return Health{State: Healthy, Message: "back"}
			}
			return Health{State: Failed, Message: "down"}
		}}
	})
	e.add(t, "f", "flaky")
	ctx := context.Background()

	e.m.Check(ctx, "f")
	e.m.Check(ctx, "f")
	s := status(e, "f")
	if !s.BreakerOpen || s.ConsecutiveFailures != 2 {
		t.Fatalf("breaker should be open after 2 failures: %+v", s)
	}
	before := atomic.LoadInt32(&calls)
	e.m.Check(ctx, "f")
	if atomic.LoadInt32(&calls) != before {
		t.Fatal("an open circuit must not call the provider")
	}

	e.now = e.now.Add(11 * time.Second)
	healthy.Store(true)
	e.m.Check(ctx, "f")
	s = status(e, "f")
	if s.State != Healthy || s.BreakerOpen || s.ConsecutiveFailures != 0 {
		t.Fatalf("should recover after the circuit window: %+v", s)
	}
}

func TestNotConfigured(t *testing.T) {
	e := newEnv(t)
	var called int32
	e.reg.Register("nc", func() Provider {
		return &fake{cfgErr: fmt.Errorf("%w: url missing", ErrNotConfigured), health: func(context.Context) Health {
			atomic.AddInt32(&called, 1)
			return Health{State: Healthy}
		}}
	})
	e.add(t, "n", "nc")
	e.m.Check(context.Background(), "n")
	if s := status(e, "n"); s.State != NotConfigured {
		t.Fatalf("expected not_configured: %+v", s)
	}
	if atomic.LoadInt32(&called) != 0 {
		t.Fatal("an unconfigured provider must not be health-checked")
	}
}

func TestUnsupportedKindAndBadInput(t *testing.T) {
	e := newEnv(t)
	e.add(t, "u", "does-not-exist")
	if s := status(e, "u"); s.State != Failed || !strings.Contains(s.Message, "unsupported") {
		t.Fatalf("unknown kind should be reported as failed: %+v", s)
	}
	if err := e.m.Add(context.Background(), store.IntegrationRecord{Kind: "x"}); err == nil {
		t.Fatal("missing id must be rejected")
	}
}

func TestConfigureErrorIsFailed(t *testing.T) {
	e := newEnv(t)
	e.reg.Register("cfgfail", func() Provider { return &fake{cfgErr: errors.New("bad value")} })
	e.add(t, "c", "cfgfail")
	if s := status(e, "c"); s.State != Failed {
		t.Fatalf("expected failed: %+v", s)
	}
}

func TestRemove(t *testing.T) {
	e := newEnv(t)
	e.reg.Register("ok", func() Provider { return &fake{health: func(context.Context) Health { return Health{State: Healthy} }} })
	e.add(t, "a", "ok")
	e.m.Check(context.Background(), "a")
	if err := e.m.Remove(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if len(e.m.Statuses()) != 0 {
		t.Fatal("removed integration should disappear")
	}
	if _, ok := e.m.Check(context.Background(), "a"); ok {
		t.Fatal("checking a removed integration should report not found")
	}
}

func TestLoadRestoresIntegrations(t *testing.T) {
	e := newEnv(t)
	e.reg.Register("ok", func() Provider { return &fake{health: func(context.Context) Health { return Health{State: Healthy} }} })
	e.add(t, "a", "ok")
	e.m.Check(context.Background(), "a")
	if err := e.m.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := status(e, "a")
	if s.ID != "a" || s.LastOK.IsZero() {
		t.Fatalf("Load should restore the integration and its last OK time: %+v", s)
	}
}
