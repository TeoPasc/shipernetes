package integrations

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func configured(t *testing.T, cfg map[string]any) Provider {
	t.Helper()
	p := newHTTPHealth()
	if err := p.Configure(cfg, EnvFileResolver{}); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHTTPHealthStates(t *testing.T) {
	cases := []struct {
		code int
		want State
	}{{200, Healthy}, {204, Healthy}, {404, Degraded}, {302, Degraded}, {500, Failed}, {503, Failed}}
	for _, c := range cases {
		c := c
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(c.code) }))
		p := configured(t, map[string]any{"url": srv.URL})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		h := p.Health(ctx)
		cancel()
		srv.Close()
		if h.State != c.want {
			t.Fatalf("HTTP %d: want %s, got %s (%s)", c.code, c.want, h.State, h.Message)
		}
	}
}

func TestHTTPHealthUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	p := configured(t, map[string]any{"url": url})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if h := p.Health(ctx); h.State != Failed {
		t.Fatalf("closed server should be failed, got %s", h.State)
	}
}

func TestHTTPHealthConfigure(t *testing.T) {
	p := newHTTPHealth()
	if err := p.Configure(map[string]any{}, EnvFileResolver{}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("missing url should be ErrNotConfigured, got %v", err)
	}
	if err := p.Configure(map[string]any{"url": "ftp://x"}, EnvFileResolver{}); err == nil || errors.Is(err, ErrNotConfigured) {
		t.Fatalf("bad scheme should be a plain error, got %v", err)
	}
}

func TestHTTPHealthSendsBearerToken(t *testing.T) {
	t.Setenv("SHIP_TEST_TOKEN", "s3cret-value")
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") }))
	defer srv.Close()
	p := configured(t, map[string]any{"url": srv.URL, "secretRef": "env:SHIP_TEST_TOKEN"})
	p.Health(context.Background())
	if got != "Bearer s3cret-value" {
		t.Fatalf("token not sent, got %q", got)
	}
}

func TestSecretResolverErrorsDoNotLeak(t *testing.T) {
	r := EnvFileResolver{}
	t.Setenv("SHIP_SET", "topsecret")
	if v, err := r.Resolve("env:SHIP_SET"); err != nil || v != "topsecret" {
		t.Fatalf("env resolve failed: %q %v", v, err)
	}
	if _, err := r.Resolve("env:SHIP_DEFINITELY_UNSET"); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("unset var should error: %v", err)
	}
	if _, err := r.Resolve("plain-text"); err == nil {
		t.Fatal("unsupported scheme should error")
	}
	if _, err := r.Resolve("file:/definitely/not/here"); err == nil {
		t.Fatal("missing file should error")
	}
}
