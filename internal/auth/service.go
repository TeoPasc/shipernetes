// Package auth handles sign-in sessions, users and role bindings.
// Session tokens are random, sent only in an HttpOnly cookie, and stored in the
// database as a SHA-256 hash, so a database leak does not leak usable sessions.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/rbac"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

const (
	CookieName = "shipernetes_session"
	// Fixed-width UTC format so stored timestamps also sort correctly as text.
	tsFmt = "2006-01-02T15:04:05.000000000Z"
)

var (
	ErrUnauthenticated = errors.New("authentication required")
	ErrLastAdmin       = errors.New("cannot remove the last global administrator")
	ErrDuplicate       = errors.New("that binding already exists")
)

// Authenticator turns a request into a principal.
type Authenticator interface {
	Authenticate(r *http.Request) (rbac.Principal, error)
}

// LocalAdmin is used only with auth.mode none (local development, loopback only).
type LocalAdmin struct{}

func (LocalAdmin) Authenticate(*http.Request) (rbac.Principal, error) {
	return rbac.Principal{
		ID: "local", Subject: "local", Name: "Local administrator",
		Bindings: []rbac.Binding{{Role: rbac.Admin, Scope: rbac.Scope{}}},
	}, nil
}

type Service struct {
	db     *sql.DB
	ttl    time.Duration
	secure bool
	now    func() time.Time
}

func NewService(s *store.Store, ttl time.Duration, secureCookies bool) *Service {
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	return &Service{db: s.DB(), ttl: ttl, secure: secureCookies, now: time.Now}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func fmtTime(t time.Time) string { return t.UTC().Format(tsFmt) }

// UpsertUser creates the user on first sign-in and refreshes email and name afterwards.
func (s *Service) UpsertUser(ctx context.Context, subject, email, name string) (string, error) {
	if subject == "" {
		return "", errors.New("subject is required")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE subject = ?`, subject).Scan(&id)
	switch {
	case err == nil:
		if _, err := s.db.ExecContext(ctx, `UPDATE users SET email = ?, display_name = ? WHERE id = ?`, email, name, id); err != nil {
			return "", fmt.Errorf("update user: %w", err)
		}
		return id, nil
	case errors.Is(err, sql.ErrNoRows):
		id, err = randomToken(12)
		if err != nil {
			return "", err
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO users(id,subject,email,display_name,created_at) VALUES(?,?,?,?,?)`,
			id, subject, email, name, fmtTime(s.now())); err != nil {
			return "", fmt.Errorf("create user: %w", err)
		}
		return id, nil
	default:
		return "", fmt.Errorf("find user: %w", err)
	}
}

func (s *Service) FindUserByEmail(ctx context.Context, email string) (string, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return "", false, nil
	}
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ? LIMIT 1`, email).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("find user: %w", err)
	}
	return id, true, nil
}

// CreateSession returns the raw token (give it to the browser once) and its expiry.
func (s *Service) CreateSession(ctx context.Context, userID string) (string, time.Time, error) {
	tok, err := randomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := s.now()
	exp := now.Add(s.ttl)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sessions(id,user_id,created_at,expires_at) VALUES(?,?,?,?)`,
		hashToken(tok), userID, fmtTime(now), fmtTime(exp)); err != nil {
		return "", time.Time{}, fmt.Errorf("create session: %w", err)
	}
	s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, fmtTime(now)) // housekeeping, errors ignored
	return tok, exp, nil
}

func (s *Service) userForToken(ctx context.Context, tok string) (string, bool, error) {
	var uid, exp string
	err := s.db.QueryRowContext(ctx, `SELECT user_id, expires_at FROM sessions WHERE id = ?`, hashToken(tok)).Scan(&uid, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("look up session: %w", err)
	}
	t, perr := time.Parse(tsFmt, exp)
	if perr != nil || !s.now().Before(t) {
		return "", false, nil
	}
	return uid, true, nil
}

func (s *Service) EndSession(ctx context.Context, tok string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, hashToken(tok))
	return err
}

// Authenticate reads the session cookie and loads the user's bindings.
func (s *Service) Authenticate(r *http.Request) (rbac.Principal, error) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return rbac.Principal{}, ErrUnauthenticated
	}
	uid, ok, err := s.userForToken(r.Context(), c.Value)
	if err != nil {
		return rbac.Principal{}, err
	}
	if !ok {
		return rbac.Principal{}, ErrUnauthenticated
	}
	p, err := s.Principal(r.Context(), uid)
	if errors.Is(err, sql.ErrNoRows) {
		return rbac.Principal{}, ErrUnauthenticated
	}
	return p, err
}

func (s *Service) SetCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: "/", Expires: expires, MaxAge: int(s.ttl.Seconds()),
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) Principal(ctx context.Context, userID string) (rbac.Principal, error) {
	p := rbac.Principal{ID: userID}
	if err := s.db.QueryRowContext(ctx, `SELECT subject, COALESCE(email,''), COALESCE(display_name,'') FROM users WHERE id = ?`, userID).
		Scan(&p.Subject, &p.Email, &p.Name); err != nil {
		return rbac.Principal{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, role, cluster, namespace, environment FROM role_bindings WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return rbac.Principal{}, fmt.Errorf("load bindings: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var b rbac.Binding
		var role string
		if err := rows.Scan(&b.ID, &role, &b.Scope.Cluster, &b.Scope.Namespace, &b.Scope.Environment); err != nil {
			return rbac.Principal{}, fmt.Errorf("scan binding: %w", err)
		}
		b.Role = rbac.Role(role)
		p.Bindings = append(p.Bindings, b)
	}
	return p, rows.Err()
}

type BindingView struct {
	ID     int64      `json:"id"`
	UserID string     `json:"userId"`
	Email  string     `json:"email"`
	Name   string     `json:"name"`
	Role   rbac.Role  `json:"role"`
	Scope  rbac.Scope `json:"scope"`
}

func (s *Service) ListBindings(ctx context.Context) ([]BindingView, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT b.id, b.user_id, COALESCE(u.email,''), COALESCE(u.display_name,''), b.role, b.cluster, b.namespace, b.environment
FROM role_bindings b JOIN users u ON u.id = b.user_id ORDER BY b.id`)
	if err != nil {
		return nil, fmt.Errorf("list bindings: %w", err)
	}
	defer rows.Close()
	out := []BindingView{}
	for rows.Next() {
		var v BindingView
		var role string
		if err := rows.Scan(&v.ID, &v.UserID, &v.Email, &v.Name, &role, &v.Scope.Cluster, &v.Scope.Namespace, &v.Scope.Environment); err != nil {
			return nil, fmt.Errorf("scan binding: %w", err)
		}
		v.Role = rbac.Role(role)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Service) AddBinding(ctx context.Context, userID string, role rbac.Role, sc rbac.Scope) (int64, error) {
	if !rbac.ValidRole(role) {
		return 0, fmt.Errorf("unknown role %q", role)
	}
	sc = sc.Normalize()
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM role_bindings WHERE user_id=? AND role=? AND cluster=? AND namespace=? AND environment=?`,
		userID, string(role), sc.Cluster, sc.Namespace, sc.Environment).Scan(&n); err != nil {
		return 0, fmt.Errorf("check binding: %w", err)
	}
	if n > 0 {
		return 0, ErrDuplicate
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO role_bindings(user_id,role,cluster,namespace,environment) VALUES(?,?,?,?,?)`,
		userID, string(role), sc.Cluster, sc.Namespace, sc.Environment)
	if err != nil {
		return 0, fmt.Errorf("add binding: %w", err)
	}
	return res.LastInsertId()
}

// RemoveBinding deletes a binding but refuses to remove the last global administrator.
// It returns sql.ErrNoRows when the binding does not exist.
func (s *Service) RemoveBinding(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var role, c, n, e string
	if err := tx.QueryRowContext(ctx, `SELECT role,cluster,namespace,environment FROM role_bindings WHERE id = ?`, id).Scan(&role, &c, &n, &e); err != nil {
		return err
	}
	if role == string(rbac.Admin) && c == "*" && n == "*" && e == "*" {
		var others int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM role_bindings WHERE role='admin' AND cluster='*' AND namespace='*' AND environment='*' AND id <> ?`, id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastAdmin
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_bindings WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// GrantBootstrap gives a configured bootstrap administrator the global admin role
// (once, when they have none). Only verified email addresses are passed in.
func (s *Service) GrantBootstrap(ctx context.Context, userID, email string, admins []string) (bool, error) {
	if email == "" {
		return false, nil
	}
	match := false
	for _, a := range admins {
		if strings.EqualFold(strings.TrimSpace(a), email) {
			match = true
		}
	}
	if !match {
		return false, nil
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM role_bindings WHERE user_id=? AND role='admin' AND cluster='*' AND namespace='*' AND environment='*'`, userID).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	if _, err := s.AddBinding(ctx, userID, rbac.Admin, rbac.Scope{}); err != nil {
		return false, err
	}
	return true, nil
}
