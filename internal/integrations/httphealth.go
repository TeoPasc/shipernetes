package integrations

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// httpHealth checks an HTTP(S) health endpoint such as Prometheus /-/ready or
// Loki /ready. It never follows redirects, so a bearer token cannot be sent elsewhere.
type httpHealth struct {
	url    string
	token  string
	client *http.Client
}

func newHTTPHealth() Provider { return &httpHealth{} }

func (h *httpHealth) Kind() string { return "http-health" }

func (h *httpHealth) Configure(cfg map[string]any, secrets SecretResolver) error {
	raw, _ := cfg["url"].(string)
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%w: config.url is required", ErrNotConfigured)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("config.url must be an http or https URL")
	}
	h.url = raw
	if ref, _ := cfg["secretRef"].(string); ref != "" {
		if secrets == nil {
			return errors.New("no secret resolver available")
		}
		tok, err := secrets.Resolve(ref)
		if err != nil {
			return fmt.Errorf("resolve secret: %w", err)
		}
		h.token = tok
	}
	h.client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return nil
}

func (h *httpHealth) Health(ctx context.Context) Health {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.url, nil)
	if err != nil {
		return Health{State: Failed, Message: "invalid request: " + err.Error()}
	}
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	start := time.Now()
	resp, err := h.client.Do(req)
	if err != nil {
		return Health{State: Failed, Message: "request failed: " + err.Error(), Latency: time.Since(start)}
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	lat := time.Since(start)
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return Health{State: Healthy, Message: fmt.Sprintf("HTTP %d", resp.StatusCode), Latency: lat}
	case resp.StatusCode >= 500:
		return Health{State: Failed, Message: fmt.Sprintf("HTTP %d", resp.StatusCode), Latency: lat}
	default:
		return Health{State: Degraded, Message: fmt.Sprintf("HTTP %d", resp.StatusCode), Latency: lat}
	}
}

func (h *httpHealth) ValidatePermissions(ctx context.Context) []PermissionCheck {
	hl := h.Health(ctx)
	return []PermissionCheck{{Name: "GET " + h.url, Allowed: hl.State == Healthy, Detail: hl.Message}}
}

func (h *httpHealth) Sync(ctx context.Context) (SyncResult, error) {
	return SyncResult{At: time.Now()}, nil
}

func (h *httpHealth) Close() error { return nil }
