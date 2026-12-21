package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/audit"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/auth"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/integrations"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/mapper"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/rbac"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

type staticAuth struct{ p rbac.Principal }

func (s staticAuth) Authenticate(*http.Request) (rbac.Principal, error) { return s.p, nil }

type noAuth struct{}

func (noAuth) Authenticate(*http.Request) (rbac.Principal, error) {
	return rbac.Principal{}, auth.ErrUnauthenticated
}

func viewerIn(ns string) staticAuth {
	return staticAuth{rbac.Principal{ID: "v", Email: "v@example.com", Bindings: []rbac.Binding{{Role: rbac.Viewer, Scope: rbac.Scope{Namespace: ns}}}}}
}

func ents() []mapper.Entity {
	mk := func(id, kind, ns string) mapper.Entity {
		return mapper.Entity{ID: id, Kind: mapper.Kind(kind), Ref: mapper.ObjectRef{Cluster: "prod", Namespace: ns, Name: id}}
	}
	return []mapper.Entity{mk("node-1", "deck", ""), mk("pay-1", "crew", "payments"), mk("pay-2", "crew", "payments"), mk("bill-1", "crew", "billing")}
}

type env struct {
	h        http.Handler
	al       *audit.Log
	sessions *auth.Service
}

func newEnv(t *testing.T, authn auth.Authenticator) *env {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	reg := integrations.NewRegistry()
	integrations.RegisterBuiltins(reg)
	mgr := integrations.NewManager(s, reg, integrations.EnvFileResolver{}, integrations.Options{})
	al := audit.New(s)
	sessions := auth.NewService(s, 0, false)
	h := NewMux(Deps{
		Entities: ents, Mode: "simulation", Message: "demo", AuthMode: "oidc",
		EnvOf: func(string) string { return "production" },
		Store: s, Integrations: mgr, Registry: reg, Audit: al, Authn: authn, Sessions: sessions,
	})
	return &env{h: h, al: al, sessions: sessions}
}

func (e *env) do(method, path, body string, csrf bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if csrf {
		req.Header.Set("X-Shipernetes-CSRF", "1")
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *env) auditHas(t *testing.T, action string) bool {
	t.Helper()
	recs, err := e.al.List(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Action == action {
			return true
		}
	}
	return false
}

func TestPublicEndpointsNeedNoLogin(t *testing.T) {
	e := newEnv(t, noAuth{})
	for _, p := range []string{"/healthz", "/readyz", "/api/v1/mode", "/"} {
		if rec := e.do("GET", p, "", false); rec.Code != http.StatusOK {
			t.Fatalf("%s should be public, got %d", p, rec.Code)
		}
	}
	if !strings.Contains(e.do("GET", "/", "", false).Body.String(), "Shipernetes") {
		t.Fatal("index page should be served")
	}
}

func TestProtectedEndpointsReturn401(t *testing.T) {
	e := newEnv(t, noAuth{})
	for _, p := range []string{"/api/state", "/api/v1/state", "/api/v1/me", "/api/v1/integrations", "/api/v1/audit", "/api/v1/roles"} {
		rec := e.do("GET", p, "", false)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "/auth/login") {
			t.Fatalf("%s should be 401 with a login URL, got %d %s", p, rec.Code, rec.Body.String())
		}
	}
}

func TestStateIsFilteredByNamespace(t *testing.T) {
	e := newEnv(t, viewerIn("payments"))
	var got []mapper.Entity
	rec := e.do("GET", "/api/v1/state", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("a payments-only viewer should see exactly 2 pods, got %+v", got)
	}
	for _, x := range got {
		if x.Ref.Namespace != "payments" {
			t.Fatalf("leaked an entity from another namespace: %+v", x)
		}
	}

	g := newEnv(t, staticAuth{rbac.Principal{ID: "g", Bindings: []rbac.Binding{{Role: rbac.Viewer, Scope: rbac.Scope{}}}}})
	var all []mapper.Entity
	json.Unmarshal(g.do("GET", "/api/v1/state", "", false).Body.Bytes(), &all)
	if len(all) != 4 {
		t.Fatalf("a global viewer should see everything, got %d", len(all))
	}
}

func TestUserWithoutRolesGets403(t *testing.T) {
	e := newEnv(t, staticAuth{rbac.Principal{ID: "new", Email: "new@example.com"}})
	if rec := e.do("GET", "/api/v1/state", "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("no roles means no access, got %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/me", "", false); rec.Code != http.StatusOK {
		t.Fatalf("/me must still work, got %d", rec.Code)
	}
}

func TestViewerCannotWriteAndDenialIsAudited(t *testing.T) {
	e := newEnv(t, staticAuth{rbac.Principal{ID: "v", Email: "v@example.com", Bindings: []rbac.Binding{{Role: rbac.Viewer, Scope: rbac.Scope{}}}}})
	if rec := e.do("GET", "/api/v1/integrations", "", false); rec.Code != http.StatusOK {
		t.Fatalf("a global viewer may list integrations, got %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/integrations", `{"id":"x","kind":"http-health"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer must not create integrations, got %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/audit", "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer must not read the audit log, got %d", rec.Code)
	}
	if rec := e.do("GET", "/api/v1/roles", "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer must not read roles, got %d", rec.Code)
	}
	if !e.auditHas(t, "access.denied") {
		t.Fatal("a denied write attempt must be audited")
	}
}

func TestScopedAdminCannotReachGlobalResources(t *testing.T) {
	e := newEnv(t, staticAuth{rbac.Principal{ID: "a", Bindings: []rbac.Binding{{Role: rbac.Admin, Scope: rbac.Scope{Environment: "development"}}}}})
	if rec := e.do("POST", "/api/v1/integrations", `{"id":"x","kind":"http-health"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("an environment-scoped admin is not a global admin, got %d", rec.Code)
	}
}

func TestWritesNeedCSRFHeader(t *testing.T) {
	e := newEnv(t, auth.LocalAdmin{})
	if rec := e.do("POST", "/api/v1/integrations", `{"id":"x","kind":"http-health"}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF header must be rejected, got %d", rec.Code)
	}
	if rec := e.do("POST", "/auth/logout", "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("logout needs the CSRF header, got %d", rec.Code)
	}
	if rec := e.do("POST", "/auth/logout", "", true); rec.Code != http.StatusNoContent {
		t.Fatalf("logout should succeed, got %d", rec.Code)
	}
}

func TestIntegrationLifecycle(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()
	e := newEnv(t, auth.LocalAdmin{})

	bad := []string{
		`{"id":"Bad ID","kind":"http-health"}`,
		`{"id":"ok","kind":"nope"}`,
		`{"id":"ok","kind":"http-health","config":{"password":"x"}}`,
		`{"id":"ok","kind":"http-health","secretRef":"plain"}`,
		`{"id":"ok","kind":"http-health","extra":1}`,
		`not json`,
	}
	for _, b := range bad {
		if rec := e.do("POST", "/api/v1/integrations", b, true); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s should be 400, got %d %s", b, rec.Code, rec.Body.String())
		}
	}

	rec := e.do("POST", "/api/v1/integrations", `{"id":"prom","kind":"http-health","name":"Prom","config":{"url":"`+target.URL+`"}}`, true)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"state":"healthy"`) {
		t.Fatalf("create should succeed and report healthy, got %d %s", rec.Code, rec.Body.String())
	}
	if !e.auditHas(t, "integration.save") {
		t.Fatal("creating an integration must be audited")
	}
	if rec := e.do("POST", "/api/v1/integrations/prom/test", "", true); rec.Code != http.StatusOK {
		t.Fatalf("test should succeed, got %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/integrations/ghost/test", "", true); rec.Code != http.StatusNotFound {
		t.Fatalf("testing an unknown integration should be 404, got %d", rec.Code)
	}
	if rec := e.do("DELETE", "/api/v1/integrations/prom", "", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete without confirmation must be rejected, got %d", rec.Code)
	}
	if rec := e.do("DELETE", "/api/v1/integrations/prom?confirm=prom", "", true); rec.Code != http.StatusNoContent {
		t.Fatalf("confirmed delete should succeed, got %d", rec.Code)
	}
	if !e.auditHas(t, "integration.delete") {
		t.Fatal("deleting an integration must be audited")
	}
	if rec := e.do("GET", "/api/v1/integrations", "", false); !strings.Contains(rec.Body.String(), `"integrations":[]`) {
		t.Fatalf("integration should be gone: %s", rec.Body.String())
	}
}

func TestRoleManagement(t *testing.T) {
	e := newEnv(t, auth.LocalAdmin{})
	ctx := context.Background()

	if rec := e.do("POST", "/api/v1/roles", `{"email":"nobody@example.com","role":"viewer"}`, true); rec.Code != http.StatusNotFound {
		t.Fatalf("granting to a user who never signed in should be 404, got %d", rec.Code)
	}
	uid, _ := e.sessions.UpsertUser(ctx, "s|1", "dev@example.com", "Dev")
	if rec := e.do("POST", "/api/v1/roles", `{"email":"dev@example.com","role":"root"}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown role should be 400, got %d", rec.Code)
	}
	body := `{"email":"dev@example.com","role":"viewer","namespace":"payments"}`
	if rec := e.do("POST", "/api/v1/roles", body, true); rec.Code != http.StatusCreated {
		t.Fatalf("grant should succeed, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do("POST", "/api/v1/roles", body, true); rec.Code != http.StatusConflict {
		t.Fatalf("a duplicate grant should be 409, got %d", rec.Code)
	}
	if !e.auditHas(t, "role.grant") {
		t.Fatal("role grants must be audited")
	}
	if rec := e.do("GET", "/api/v1/roles", "", false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "dev@example.com") {
		t.Fatalf("listing roles failed: %d %s", rec.Code, rec.Body.String())
	}

	// the last global administrator cannot be removed
	adminID, err := e.sessions.AddBinding(ctx, uid, rbac.Admin, rbac.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.do("DELETE", "/api/v1/roles/"+itoa(adminID)+"?confirm="+itoa(adminID), "", true); rec.Code != http.StatusConflict {
		t.Fatalf("removing the last admin should be 409, got %d", rec.Code)
	}
	if rec := e.do("DELETE", "/api/v1/roles/"+itoa(adminID), "", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("removal needs confirmation, got %d", rec.Code)
	}
	if rec := e.do("DELETE", "/api/v1/roles/99999?confirm=99999", "", true); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown binding should be 404, got %d", rec.Code)
	}
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestMeReportsCapabilities(t *testing.T) {
	e := newEnv(t, auth.LocalAdmin{})
	var m struct {
		Can map[string]bool `json:"can"`
	}
	if err := json.Unmarshal(e.do("GET", "/api/v1/me", "", false).Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if !m.Can["rolesWrite"] || !m.Can["integrationsWrite"] {
		t.Fatalf("local admin should be able to do everything: %+v", m)
	}
	v := newEnv(t, viewerIn("payments"))
	json.Unmarshal(v.do("GET", "/api/v1/me", "", false).Body.Bytes(), &m)
	if m.Can["rolesWrite"] || m.Can["integrationsWrite"] || m.Can["auditRead"] {
		t.Fatalf("a scoped viewer must have no write capabilities: %+v", m)
	}
}

func TestReadyFailsWhenStoreClosed(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := NewMux(Deps{Store: s, Authn: noAuth{}})
	s.Close()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a closed store should make /readyz fail, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("liveness must not depend on the store, got %d", rec.Code)
	}
}

func TestMethodsAndUnknownPaths(t *testing.T) {
	e := newEnv(t, auth.LocalAdmin{})
	for _, p := range []string{"/api/v1/state", "/api/v1/audit", "/api/v1/me"} {
		if rec := e.do("POST", p, "", true); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s should be 405, got %d", p, rec.Code)
		}
	}
	if rec := e.do("GET", "/nope", "", false); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path should be 404, got %d", rec.Code)
	}
	if rec := e.do("GET", "/auth/callback", "", false); rec.Code != http.StatusNotFound {
		t.Fatalf("callback without OIDC should be 404, got %d", rec.Code)
	}
}
