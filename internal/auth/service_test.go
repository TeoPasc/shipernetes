package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/rbac"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

type fixture struct {
	svc   *Service
	st    *store.Store
	clock time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fixture{st: st, clock: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}
	f.svc = NewService(st, time.Hour, false)
	f.svc.now = func() time.Time { return f.clock }
	return f
}

func reqWithCookie(tok string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	if tok != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	}
	return r
}

func TestUserAndSessionLifecycle(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	uid, err := f.svc.UpsertUser(ctx, "https://idp|abc", "Alice@Example.com", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.svc.UpsertUser(ctx, "https://idp|abc", "alice@example.com", "Alice A")
	if err != nil || again != uid {
		t.Fatalf("the same subject must keep the same user: %q vs %q (%v)", again, uid, err)
	}
	if id, ok, _ := f.svc.FindUserByEmail(ctx, "ALICE@example.com"); !ok || id != uid {
		t.Fatal("email lookup should be case-insensitive")
	}

	tok, _, err := f.svc.CreateSession(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.svc.Authenticate(reqWithCookie(tok))
	if err != nil || p.ID != uid || p.Email != "alice@example.com" || p.Name != "Alice A" {
		t.Fatalf("unexpected principal: %+v (%v)", p, err)
	}

	var raw, hashed int
	f.st.DB().QueryRow(`SELECT COUNT(1) FROM sessions WHERE id = ?`, tok).Scan(&raw)
	f.st.DB().QueryRow(`SELECT COUNT(1) FROM sessions WHERE id = ?`, hashToken(tok)).Scan(&hashed)
	if raw != 0 || hashed != 1 {
		t.Fatalf("the raw token must never be stored (raw=%d hashed=%d)", raw, hashed)
	}

	if err := f.svc.EndSession(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authenticate(reqWithCookie(tok)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("an ended session must not authenticate, got %v", err)
	}
}

func TestSessionExpiresAndBadTokens(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	uid, _ := f.svc.UpsertUser(ctx, "s|1", "a@example.com", "A")
	tok, _, _ := f.svc.CreateSession(ctx, uid)
	f.clock = f.clock.Add(2 * time.Hour)
	if _, err := f.svc.Authenticate(reqWithCookie(tok)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("an expired session must not authenticate, got %v", err)
	}
	for _, c := range []string{"", "garbage"} {
		if _, err := f.svc.Authenticate(reqWithCookie(c)); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("cookie %q must not authenticate, got %v", c, err)
		}
	}
}

func TestBindingsAndLastAdminProtection(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u1, _ := f.svc.UpsertUser(ctx, "s|1", "one@example.com", "One")
	u2, _ := f.svc.UpsertUser(ctx, "s|2", "two@example.com", "Two")

	b1, err := f.svc.AddBinding(ctx, u1, rbac.Admin, rbac.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.AddBinding(ctx, u1, rbac.Admin, rbac.Scope{}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate binding should be rejected, got %v", err)
	}
	if _, err := f.svc.AddBinding(ctx, u1, rbac.Role("root"), rbac.Scope{}); err == nil {
		t.Fatal("unknown role must be rejected")
	}
	if err := f.svc.RemoveBinding(ctx, b1); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("the last global admin must be protected, got %v", err)
	}
	if _, err := f.svc.AddBinding(ctx, u2, rbac.Admin, rbac.Scope{}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RemoveBinding(ctx, b1); err != nil {
		t.Fatalf("removing one of two admins should work: %v", err)
	}
	if err := f.svc.RemoveBinding(ctx, 9999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unknown binding should report ErrNoRows, got %v", err)
	}

	if _, err := f.svc.AddBinding(ctx, u1, rbac.Viewer, rbac.Scope{Namespace: "payments"}); err != nil {
		t.Fatal(err)
	}
	p, err := f.svc.Principal(ctx, u1)
	if err != nil || len(p.Bindings) != 1 || p.Bindings[0].Scope.Namespace != "payments" || p.Bindings[0].Scope.Cluster != "*" {
		t.Fatalf("principal should carry its normalized bindings: %+v (%v)", p, err)
	}
	if !p.Can(rbac.StateRead, rbac.Resource{Namespace: "payments"}) || p.Can(rbac.StateRead, rbac.Resource{Namespace: "billing"}) {
		t.Fatal("loaded bindings must be enforced")
	}
	list, err := f.svc.ListBindings(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected two bindings, got %+v (%v)", list, err)
	}
}

func TestBootstrapAdmin(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	uid, _ := f.svc.UpsertUser(ctx, "s|1", "boss@example.com", "Boss")
	admins := []string{" Boss@Example.com "}

	if ok, err := f.svc.GrantBootstrap(ctx, uid, "", admins); ok || err != nil {
		t.Fatalf("no verified email means no grant: %v %v", ok, err)
	}
	if ok, _ := f.svc.GrantBootstrap(ctx, uid, "other@example.com", admins); ok {
		t.Fatal("non-listed email must not be granted")
	}
	if ok, err := f.svc.GrantBootstrap(ctx, uid, "boss@example.com", admins); !ok || err != nil {
		t.Fatalf("listed email should be granted once: %v %v", ok, err)
	}
	if ok, _ := f.svc.GrantBootstrap(ctx, uid, "boss@example.com", admins); ok {
		t.Fatal("the grant must not repeat")
	}
	p, _ := f.svc.Principal(ctx, uid)
	if !p.Can(rbac.RolesWrite, rbac.Resource{}) {
		t.Fatal("bootstrap admin should be a global admin")
	}
}

func TestLocalAdminCanDoEverything(t *testing.T) {
	p, err := LocalAdmin{}.Authenticate(nil)
	if err != nil || !p.Can(rbac.IntegrationsWrite, rbac.Resource{}) || !p.Can(rbac.StateRead, rbac.Resource{Cluster: "x", Namespace: "y"}) {
		t.Fatalf("local admin should be a global admin: %+v (%v)", p, err)
	}
}

func TestCookieFlags(t *testing.T) {
	f := newFixture(t)
	f.svc.secure = true
	rec := httptest.NewRecorder()
	f.svc.SetCookie(rec, "tok", f.clock.Add(time.Hour))
	cs := rec.Result().Cookies()
	if len(cs) != 1 || !cs[0].HttpOnly || !cs[0].Secure || cs[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie must be HttpOnly, Secure and SameSite=Lax: %+v", cs)
	}
	rec = httptest.NewRecorder()
	f.svc.ClearCookie(rec)
	if cs := rec.Result().Cookies(); len(cs) != 1 || cs[0].MaxAge >= 0 {
		t.Fatalf("clearing must expire the cookie: %+v", cs)
	}
}
