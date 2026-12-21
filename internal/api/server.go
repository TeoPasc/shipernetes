// Package api exposes the HTTP API. Every endpoint except the health probes,
// the page, /api/v1/mode and the /auth routes requires a signed-in principal,
// and every action is checked against that principal's role bindings.
package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/audit"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/auth"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/integrations"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/mapper"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/rbac"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/web"
)

type Deps struct {
	Entities     func() []mapper.Entity
	Mode         string // simulation | not_configured | live
	Message      string
	AuthMode     string // none | oidc
	EnvOf        func(cluster string) string
	Store        *store.Store
	Integrations *integrations.Manager
	Registry     *integrations.Registry
	Audit        *audit.Log
	Authn        auth.Authenticator
	Sessions     *auth.Service
	OIDC         *auth.OIDC
}

type integrationDTO struct {
	ID                  string     `json:"id"`
	Kind                string     `json:"kind"`
	Name                string     `json:"name"`
	State               string     `json:"state"`
	Message             string     `json:"message"`
	LastOK              *time.Time `json:"lastOkAt,omitempty"`
	LastChecked         *time.Time `json:"lastCheckedAt,omitempty"`
	ConsecutiveFailures int        `json:"consecutiveFailures"`
	LatencyMs           int64      `json:"latencyMs"`
	BreakerOpen         bool       `json:"breakerOpen"`
}

func toDTO(s integrations.Status) integrationDTO {
	return integrationDTO{
		ID: s.ID, Kind: s.Kind, Name: s.Name, State: string(s.State), Message: s.Message,
		LastOK: tp(s.LastOK), LastChecked: tp(s.LastChecked),
		ConsecutiveFailures: s.ConsecutiveFailures, LatencyMs: s.Latency.Milliseconds(), BreakerOpen: s.BreakerOpen,
	}
}

func tp(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// byMethod dispatches on the HTTP method and answers 405 for the rest.
func byMethod(m map[string]http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		method := r.Method
		if method == http.MethodHead {
			method = http.MethodGet
		}
		if h, ok := m[method]; ok {
			h(w, r)
			return
		}
		allow := make([]string, 0, len(m))
		for k := range m {
			allow = append(allow, k)
		}
		w.Header().Set("Allow", strings.Join(allow, ", "))
		errJSON(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type handler func(w http.ResponseWriter, r *http.Request, p rbac.Principal)

func actor(p rbac.Principal) string {
	if p.Email != "" {
		return p.Email
	}
	return p.ID
}

func (d Deps) record(ctx context.Context, p rbac.Principal, action, target, outcome string, detail map[string]any) {
	if d.Audit == nil {
		return
	}
	if _, err := d.Audit.Append(ctx, actor(p), action, target, outcome, detail); err != nil {
		slog.Warn("audit write failed", "action", action, "error", err)
	}
}

func (d Deps) authnQuiet(r *http.Request) (rbac.Principal, error) {
	if d.Authn == nil {
		return rbac.Principal{}, auth.ErrUnauthenticated
	}
	return d.Authn.Authenticate(r)
}

// authn resolves the caller or writes a 401/500 response.
func (d Deps) authn(w http.ResponseWriter, r *http.Request) (rbac.Principal, bool) {
	if d.Authn == nil {
		errJSON(w, http.StatusInternalServerError, "authentication is not configured")
		return rbac.Principal{}, false
	}
	p, err := d.Authn.Authenticate(r)
	if errors.Is(err, auth.ErrUnauthenticated) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required", "loginUrl": "/auth/login"})
		return rbac.Principal{}, false
	}
	if err != nil {
		slog.Error("authentication failed", "error", err)
		errJSON(w, http.StatusInternalServerError, "authentication failed")
		return rbac.Principal{}, false
	}
	return p, true
}

func csrfOK(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead || r.Header.Get("X-Shipernetes-CSRF") != ""
}

// guard requires a signed-in caller who may perform action on global resources.
func (d Deps) guard(action rbac.Action, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := d.authn(w, r)
		if !ok {
			return
		}
		if !csrfOK(r) {
			errJSON(w, http.StatusForbidden, "missing X-Shipernetes-CSRF header")
			return
		}
		if !p.Can(action, rbac.Resource{}) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				d.record(r.Context(), p, "access.denied", r.URL.Path, "denied", map[string]any{"action": string(action), "method": r.Method})
			}
			errJSON(w, http.StatusForbidden, "forbidden")
			return
		}
		h(w, r, p)
	}
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func (d Deps) kindSupported(kind string) bool {
	if d.Registry == nil {
		return false
	}
	for _, k := range d.Registry.Kinds() {
		if k == kind {
			return true
		}
	}
	return false
}

func (d Deps) createIntegration(w http.ResponseWriter, r *http.Request, p rbac.Principal) {
	if d.Integrations == nil {
		errJSON(w, http.StatusServiceUnavailable, "integrations are not available")
		return
	}
	var in struct {
		ID        string         `json:"id"`
		Kind      string         `json:"kind"`
		Name      string         `json:"name"`
		Config    map[string]any `json:"config"`
		SecretRef string         `json:"secretRef"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !idRe.MatchString(in.ID) {
		errJSON(w, http.StatusBadRequest, "id must use lowercase letters, digits and dashes")
		return
	}
	if !d.kindSupported(in.Kind) {
		errJSON(w, http.StatusBadRequest, "unsupported integration kind")
		return
	}
	if in.SecretRef != "" && !strings.HasPrefix(in.SecretRef, "env:") && !strings.HasPrefix(in.SecretRef, "file:") {
		errJSON(w, http.StatusBadRequest, "secretRef must be env:NAME or file:PATH")
		return
	}
	for k := range in.Config {
		if audit.LooksSensitive(k) {
			errJSON(w, http.StatusBadRequest, "config key "+strconv.Quote(k)+" looks like a secret; use secretRef instead")
			return
		}
	}
	cj, err := json.Marshal(in.Config)
	if err != nil || string(cj) == "null" {
		cj = []byte("{}")
	}
	rec := store.IntegrationRecord{ID: in.ID, Kind: in.Kind, Name: in.Name, ConfigJSON: string(cj), SecretRef: in.SecretRef, Enabled: true}
	if err := d.Integrations.Add(r.Context(), rec); err != nil {
		slog.Error("save integration failed", "id", in.ID, "error", err)
		errJSON(w, http.StatusInternalServerError, "could not save the integration")
		return
	}
	d.record(r.Context(), p, "integration.save", in.ID, "success", map[string]any{"kind": in.Kind, "hasSecretRef": in.SecretRef != ""})
	st, _ := d.Integrations.Check(r.Context(), in.ID)
	writeJSON(w, http.StatusCreated, toDTO(st))
}

func (d Deps) integrationItem(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/integrations/"), "/")
	id, sub := parts[0], ""
	if len(parts) > 2 || id == "" {
		errJSON(w, http.StatusNotFound, "not found")
		return
	}
	if len(parts) == 2 {
		sub = parts[1]
	}
	switch {
	case r.Method == http.MethodPost && sub == "test":
		d.guard(rbac.IntegrationsWrite, func(w http.ResponseWriter, r *http.Request, p rbac.Principal) {
			if d.Integrations == nil {
				errJSON(w, http.StatusServiceUnavailable, "integrations are not available")
				return
			}
			st, ok := d.Integrations.Check(r.Context(), id)
			if !ok {
				errJSON(w, http.StatusNotFound, "no such integration")
				return
			}
			d.record(r.Context(), p, "integration.test", id, "success", map[string]any{"state": string(st.State)})
			writeJSON(w, http.StatusOK, toDTO(st))
		})(w, r)
	case r.Method == http.MethodDelete && sub == "":
		d.guard(rbac.IntegrationsWrite, func(w http.ResponseWriter, r *http.Request, p rbac.Principal) {
			if r.URL.Query().Get("confirm") != id {
				errJSON(w, http.StatusBadRequest, "confirmation required: add ?confirm="+id)
				return
			}
			if d.Integrations == nil {
				errJSON(w, http.StatusServiceUnavailable, "integrations are not available")
				return
			}
			if err := d.Integrations.Remove(r.Context(), id); err != nil {
				errJSON(w, http.StatusInternalServerError, "could not remove the integration")
				return
			}
			d.record(r.Context(), p, "integration.delete", id, "success", nil)
			w.WriteHeader(http.StatusNoContent)
		})(w, r)
	case sub == "" || sub == "test":
		w.Header().Set("Allow", "DELETE, POST")
		errJSON(w, http.StatusMethodNotAllowed, "method not allowed")
	default:
		errJSON(w, http.StatusNotFound, "not found")
	}
}

func (d Deps) listRoles(w http.ResponseWriter, r *http.Request, _ rbac.Principal) {
	if d.Sessions == nil {
		writeJSON(w, http.StatusOK, map[string]any{"bindings": []auth.BindingView{}})
		return
	}
	list, err := d.Sessions.ListBindings(r.Context())
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "could not read role bindings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bindings": list})
}

func (d Deps) grantRole(w http.ResponseWriter, r *http.Request, p rbac.Principal) {
	if d.Sessions == nil {
		errJSON(w, http.StatusServiceUnavailable, "role management is not available")
		return
	}
	var in struct {
		Email       string `json:"email"`
		Role        string `json:"role"`
		Cluster     string `json:"cluster"`
		Namespace   string `json:"namespace"`
		Environment string `json:"environment"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !rbac.ValidRole(rbac.Role(in.Role)) {
		errJSON(w, http.StatusBadRequest, "role must be viewer, responder, security_analyst or admin")
		return
	}
	uid, found, err := d.Sessions.FindUserByEmail(r.Context(), in.Email)
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "could not look up the user")
		return
	}
	if !found {
		errJSON(w, http.StatusNotFound, "no user with that email has signed in yet")
		return
	}
	sc := rbac.Scope{Cluster: in.Cluster, Namespace: in.Namespace, Environment: in.Environment}.Normalize()
	id, err := d.Sessions.AddBinding(r.Context(), uid, rbac.Role(in.Role), sc)
	if errors.Is(err, auth.ErrDuplicate) {
		errJSON(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "could not add the role binding")
		return
	}
	d.record(r.Context(), p, "role.grant", strings.ToLower(in.Email), "success",
		map[string]any{"role": in.Role, "cluster": sc.Cluster, "namespace": sc.Namespace, "environment": sc.Environment})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (d Deps) roleItem(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/roles/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		errJSON(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		errJSON(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	d.guard(rbac.RolesWrite, func(w http.ResponseWriter, r *http.Request, p rbac.Principal) {
		if r.URL.Query().Get("confirm") != idStr {
			errJSON(w, http.StatusBadRequest, "confirmation required: add ?confirm="+idStr)
			return
		}
		if d.Sessions == nil {
			errJSON(w, http.StatusServiceUnavailable, "role management is not available")
			return
		}
		err := d.Sessions.RemoveBinding(r.Context(), id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			errJSON(w, http.StatusNotFound, "no such binding")
		case errors.Is(err, auth.ErrLastAdmin):
			errJSON(w, http.StatusConflict, err.Error())
		case err != nil:
			errJSON(w, http.StatusInternalServerError, "could not remove the binding")
		default:
			d.record(r.Context(), p, "role.revoke", idStr, "success", nil)
			w.WriteHeader(http.StatusNoContent)
		}
	})(w, r)
}

func (d Deps) state(w http.ResponseWriter, r *http.Request) {
	p, ok := d.authn(w, r)
	if !ok {
		return
	}
	if !p.HasAction(rbac.StateRead) {
		errJSON(w, http.StatusForbidden, "your account has no access yet; ask an administrator for a role")
		return
	}
	var all []mapper.Entity
	if d.Entities != nil {
		all = d.Entities()
	}
	out := []mapper.Entity{}
	for _, e := range all {
		env := ""
		if d.EnvOf != nil {
			env = d.EnvOf(e.Ref.Cluster)
		}
		if p.Can(rbac.StateRead, rbac.Resource{Cluster: e.Ref.Cluster, Namespace: e.Ref.Namespace, Environment: env}) {
			out = append(out, e)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (d Deps) me(w http.ResponseWriter, r *http.Request) {
	p, ok := d.authn(w, r)
	if !ok {
		return
	}
	type b struct {
		ID          int64  `json:"id"`
		Role        string `json:"role"`
		Cluster     string `json:"cluster"`
		Namespace   string `json:"namespace"`
		Environment string `json:"environment"`
	}
	bs := []b{}
	for _, x := range p.Bindings {
		s := x.Scope.Normalize()
		bs = append(bs, b{ID: x.ID, Role: string(x.Role), Cluster: s.Cluster, Namespace: s.Namespace, Environment: s.Environment})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": p.ID, "email": p.Email, "name": p.Name, "authMode": d.AuthMode, "bindings": bs,
		"can": map[string]bool{
			"integrationsWrite": p.Can(rbac.IntegrationsWrite, rbac.Resource{}),
			"auditRead":         p.Can(rbac.AuditRead, rbac.Resource{}),
			"rolesWrite":        p.Can(rbac.RolesWrite, rbac.Resource{}),
		},
	})
}

func NewMux(d Deps) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", byMethod(map[string]http.HandlerFunc{"GET": func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	}}))

	mux.HandleFunc("/readyz", byMethod(map[string]http.HandlerFunc{"GET": func(w http.ResponseWriter, r *http.Request) {
		if d.Store != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := d.Store.Ping(ctx); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ready": false, "error": "store unavailable"})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ready": true})
	}}))

	state := byMethod(map[string]http.HandlerFunc{"GET": d.state})
	mux.HandleFunc("/api/state", state)
	mux.HandleFunc("/api/v1/state", state)

	mux.HandleFunc("/api/v1/mode", byMethod(map[string]http.HandlerFunc{"GET": func(w http.ResponseWriter, _ *http.Request) {
		resp := map[string]any{"mode": d.Mode, "message": d.Message, "auth": d.AuthMode}
		if d.AuthMode == "none" {
			resp["warning"] = "Authentication is disabled. Local development only."
		}
		writeJSON(w, http.StatusOK, resp)
	}}))

	mux.HandleFunc("/api/v1/me", byMethod(map[string]http.HandlerFunc{"GET": d.me}))

	mux.HandleFunc("/api/v1/integrations", byMethod(map[string]http.HandlerFunc{
		"GET": d.guard(rbac.IntegrationsRead, func(w http.ResponseWriter, _ *http.Request, _ rbac.Principal) {
			list := []integrationDTO{}
			if d.Integrations != nil {
				for _, s := range d.Integrations.Statuses() {
					list = append(list, toDTO(s))
				}
			}
			kinds := []string{}
			if d.Registry != nil {
				kinds = d.Registry.Kinds()
			}
			writeJSON(w, http.StatusOK, map[string]any{"integrations": list, "supportedKinds": kinds})
		}),
		"POST": d.guard(rbac.IntegrationsWrite, d.createIntegration),
	}))
	mux.HandleFunc("/api/v1/integrations/", d.integrationItem)

	mux.HandleFunc("/api/v1/audit", byMethod(map[string]http.HandlerFunc{
		"GET": d.guard(rbac.AuditRead, func(w http.ResponseWriter, r *http.Request, _ rbac.Principal) {
			recs := []audit.Record{}
			if d.Audit != nil {
				limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
				before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
				got, err := d.Audit.List(r.Context(), limit, before)
				if err != nil {
					errJSON(w, http.StatusInternalServerError, "could not read audit log")
					return
				}
				if got != nil {
					recs = got
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{"records": recs})
		}),
	}))

	mux.HandleFunc("/api/v1/roles", byMethod(map[string]http.HandlerFunc{
		"GET":  d.guard(rbac.RolesRead, d.listRoles),
		"POST": d.guard(rbac.RolesWrite, d.grantRole),
	}))
	mux.HandleFunc("/api/v1/roles/", d.roleItem)

	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if d.OIDC == nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		d.OIDC.Login(w, r)
	})
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		if d.OIDC == nil {
			http.NotFound(w, r)
			return
		}
		d.OIDC.Callback(w, r)
	})
	mux.HandleFunc("/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			errJSON(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if !csrfOK(r) {
			errJSON(w, http.StatusForbidden, "missing X-Shipernetes-CSRF header")
			return
		}
		if d.Sessions != nil {
			if c, err := r.Cookie(auth.CookieName); err == nil && c.Value != "" {
				if p, aerr := d.authnQuiet(r); aerr == nil {
					d.record(r.Context(), p, "auth.logout", "", "success", nil)
				}
				d.Sessions.EndSession(r.Context(), c.Value)
			}
			d.Sessions.ClearCookie(w)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/", byMethod(map[string]http.HandlerFunc{"GET": func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(web.Index)
	}}))
	return mux
}
