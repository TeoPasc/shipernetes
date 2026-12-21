package integrations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

type Options struct {
	CheckInterval    time.Duration // default 30s
	CheckTimeout     time.Duration // default 5s
	FailureThreshold int           // consecutive failures before the circuit opens, default 3
	OpenFor          time.Duration // how long the circuit stays open, default 60s
	Now              func() time.Time
}

// Status is the live view of one integration.
type Status struct {
	ID                  string
	Kind                string
	Name                string
	State               State
	Message             string
	LastOK              time.Time
	LastChecked         time.Time
	ConsecutiveFailures int
	Latency             time.Duration
	BreakerOpen         bool
}

type entry struct {
	rec       store.IntegrationRecord
	prov      Provider // nil when the provider could not be built
	st        Status
	openUntil time.Time
}

type Manager struct {
	st      *store.Store
	reg     *Registry
	secrets SecretResolver
	opts    Options

	mu      sync.Mutex
	entries map[string]*entry
}

func NewManager(s *store.Store, reg *Registry, secrets SecretResolver, opts Options) *Manager {
	if opts.CheckInterval <= 0 {
		opts.CheckInterval = 30 * time.Second
	}
	if opts.CheckTimeout <= 0 {
		opts.CheckTimeout = 5 * time.Second
	}
	if opts.FailureThreshold <= 0 {
		opts.FailureThreshold = 3
	}
	if opts.OpenFor <= 0 {
		opts.OpenFor = 60 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Manager{st: s, reg: reg, secrets: secrets, opts: opts, entries: map[string]*entry{}}
}

func (m *Manager) newEntry(rec store.IntegrationRecord) *entry {
	e := &entry{rec: rec, st: Status{ID: rec.ID, Kind: rec.Kind, Name: rec.Name}}
	p, state, msg := m.build(rec)
	e.prov, e.st.State, e.st.Message = p, state, msg
	return e
}

func (m *Manager) build(rec store.IntegrationRecord) (Provider, State, string) {
	p, err := m.reg.New(rec.Kind)
	if err != nil {
		return nil, Failed, err.Error()
	}
	cfg := map[string]any{}
	if rec.ConfigJSON != "" {
		if err := json.Unmarshal([]byte(rec.ConfigJSON), &cfg); err != nil {
			return nil, Failed, "invalid configuration: " + err.Error()
		}
	}
	if rec.SecretRef != "" {
		cfg["secretRef"] = rec.SecretRef
	}
	if err := p.Configure(cfg, m.secrets); err != nil {
		if errors.Is(err, ErrNotConfigured) {
			return nil, NotConfigured, err.Error()
		}
		return nil, Failed, "configuration failed: " + err.Error()
	}
	return p, Connecting, "waiting for first check"
}

// Load reads all enabled integrations from the store and configures them.
// A broken integration is reported in its own status; Load does not fail for it.
func (m *Manager) Load(ctx context.Context) error {
	recs, err := m.st.ListIntegrations(ctx)
	if err != nil {
		return err
	}
	old, err := m.st.ListStatuses(ctx)
	if err != nil {
		return err
	}
	lastOK := map[string]time.Time{}
	for _, s := range old {
		lastOK[s.IntegrationID] = s.LastOK
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = map[string]*entry{}
	for _, r := range recs {
		if !r.Enabled {
			continue
		}
		e := m.newEntry(r)
		e.st.LastOK = lastOK[r.ID]
		m.entries[r.ID] = e
	}
	return nil
}

// Add saves an integration and starts managing it (replacing an existing one with the same ID).
func (m *Manager) Add(ctx context.Context, rec store.IntegrationRecord) error {
	if rec.ID == "" || rec.Kind == "" {
		return errors.New("integration id and kind are required")
	}
	if rec.Name == "" {
		rec.Name = rec.ID
	}
	if err := m.st.UpsertIntegration(ctx, rec); err != nil {
		return err
	}
	var old Provider
	m.mu.Lock()
	if e, ok := m.entries[rec.ID]; ok {
		old = e.prov
		delete(m.entries, rec.ID)
	}
	if rec.Enabled {
		m.entries[rec.ID] = m.newEntry(rec)
	}
	m.mu.Unlock()
	closeQuietly(old)
	return nil
}

func (m *Manager) Remove(ctx context.Context, id string) error {
	if err := m.st.DeleteIntegration(ctx, id); err != nil {
		return err
	}
	var old Provider
	m.mu.Lock()
	if e, ok := m.entries[id]; ok {
		old = e.prov
		delete(m.entries, id)
	}
	m.mu.Unlock()
	closeQuietly(old)
	return nil
}

func closeQuietly(p Provider) {
	if p == nil {
		return
	}
	defer func() { recover() }()
	p.Close()
}

// Check runs one health check for one integration (respecting its circuit breaker).
func (m *Manager) Check(ctx context.Context, id string) (Status, bool) {
	m.mu.Lock()
	e, ok := m.entries[id]
	if !ok {
		m.mu.Unlock()
		return Status{}, false
	}
	now := m.opts.Now()
	if e.prov == nil {
		e.st.LastChecked = now
		st := e.st
		m.mu.Unlock()
		m.persist(ctx, st)
		return st, true
	}
	if now.Before(e.openUntil) {
		e.st.State = Failed
		e.st.BreakerOpen = true
		e.st.Message = "circuit open after repeated failures; next attempt after " + e.openUntil.UTC().Format(time.RFC3339)
		st := e.st
		m.mu.Unlock()
		m.persist(ctx, st)
		return st, true
	}
	prov := e.prov
	m.mu.Unlock()

	h := m.runHealth(ctx, prov)

	m.mu.Lock()
	cur, still := m.entries[id]
	if !still || cur != e {
		m.mu.Unlock()
		return Status{}, false
	}
	now = m.opts.Now()
	e.st.LastChecked = now
	e.st.Latency = h.Latency
	e.st.Message = h.Message
	switch h.State {
	case Healthy, Degraded:
		e.st.State = h.State
		e.st.ConsecutiveFailures = 0
		e.st.LastOK = now
		e.st.BreakerOpen = false
		e.openUntil = time.Time{}
	case NotConfigured:
		e.st.State = NotConfigured
	default:
		e.st.State = Failed
		if h.State != Failed && h.Message == "" {
			e.st.Message = "provider returned an unknown state"
		}
		e.st.ConsecutiveFailures++
		if e.st.ConsecutiveFailures >= m.opts.FailureThreshold {
			e.openUntil = now.Add(m.opts.OpenFor)
			e.st.BreakerOpen = true
		}
	}
	st := e.st
	m.mu.Unlock()
	m.persist(ctx, st)
	return st, true
}

// runHealth calls the provider with a timeout and recovers from panics, so one
// misbehaving provider cannot block or crash the platform.
func (m *Manager) runHealth(ctx context.Context, p Provider) Health {
	cctx, cancel := context.WithTimeout(ctx, m.opts.CheckTimeout)
	defer cancel()
	ch := make(chan Health, 1)
	start := time.Now()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- Health{State: Failed, Message: fmt.Sprintf("provider panicked: %v", r)}
			}
		}()
		ch <- p.Health(cctx)
	}()
	select {
	case h := <-ch:
		if h.Latency == 0 {
			h.Latency = time.Since(start)
		}
		return h
	case <-cctx.Done():
		return Health{State: Failed, Message: "health check timed out after " + m.opts.CheckTimeout.String(), Latency: time.Since(start)}
	}
}

func (m *Manager) persist(ctx context.Context, st Status) {
	err := m.st.SaveStatus(ctx, store.StatusRecord{
		IntegrationID: st.ID, State: string(st.State), Message: st.Message,
		LastOK: st.LastOK, LastChecked: st.LastChecked, ConsecutiveFailures: st.ConsecutiveFailures,
	})
	if err != nil {
		slog.Warn("could not persist integration status", "id", st.ID, "error", err)
	}
}

// CheckAll checks every integration concurrently.
func (m *Manager) CheckAll(ctx context.Context) {
	m.mu.Lock()
	ids := make([]string, 0, len(m.entries))
	for id := range m.entries {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			m.Check(ctx, id)
		}(id)
	}
	wg.Wait()
}

// Run checks all integrations now and then on every interval until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.CheckAll(ctx)
	t := time.NewTicker(m.opts.CheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.CheckAll(ctx)
		}
	}
}

func (m *Manager) Statuses() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, e.st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *Manager) Close() {
	m.mu.Lock()
	var ps []Provider
	for _, e := range m.entries {
		ps = append(ps, e.prov)
	}
	m.entries = map[string]*entry{}
	m.mu.Unlock()
	for _, p := range ps {
		closeQuietly(p)
	}
}
