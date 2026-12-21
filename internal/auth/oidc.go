package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDC runs the authorization-code flow with PKCE, state and nonce.
type OIDC struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	svc      *Service
	admins   []string
	secure   bool

	// Audit, when set, receives sign-in events.
	Audit func(ctx context.Context, actor, action, target, outcome string, detail map[string]any)
}

func NewOIDC(ctx context.Context, issuer, clientID, clientSecret, redirectURL string, svc *Service, admins []string) (*OIDC, error) {
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery failed for %s: %w", issuer, err)
	}
	return &OIDC{
		oauth: oauth2.Config{
			ClientID: clientID, ClientSecret: clientSecret, Endpoint: p.Endpoint(), RedirectURL: redirectURL,
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier: p.Verifier(&oidc.Config{ClientID: clientID}),
		svc:      svc,
		admins:   admins,
		secure:   strings.HasPrefix(redirectURL, "https://"),
	}, nil
}

const (
	cState = "shipernetes_state"
	cNonce = "shipernetes_nonce"
	cPKCE  = "shipernetes_pkce"
)

func (o *OIDC) setTemp(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/auth", MaxAge: 600,
		HttpOnly: true, Secure: o.secure, SameSite: http.SameSiteLaxMode})
}

func (o *OIDC) clearTemp(w http.ResponseWriter) {
	for _, n := range []string{cState, cNonce, cPKCE} {
		http.SetCookie(w, &http.Cookie{Name: n, Value: "", Path: "/auth", MaxAge: -1,
			HttpOnly: true, Secure: o.secure, SameSite: http.SameSiteLaxMode})
	}
}

func (o *OIDC) audit(ctx context.Context, actor, action, outcome string, detail map[string]any) {
	if o.Audit != nil {
		o.Audit(ctx, actor, action, "", outcome, detail)
	}
}

// Login starts the flow: it sets short-lived cookies and redirects to the identity provider.
func (o *OIDC) Login(w http.ResponseWriter, r *http.Request) {
	state, err1 := randomToken(24)
	nonce, err2 := randomToken(24)
	if err := errors.Join(err1, err2); err != nil {
		http.Error(w, "could not start sign-in", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	o.setTemp(w, cState, state)
	o.setTemp(w, cNonce, nonce)
	o.setTemp(w, cPKCE, verifier)
	http.Redirect(w, r, o.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (o *OIDC) fail(w http.ResponseWriter, r *http.Request, msg string, code int) {
	o.clearTemp(w)
	o.audit(r.Context(), "anonymous", "auth.login", "failure", map[string]any{"reason": msg})
	http.Error(w, msg, code)
}

// Callback finishes the flow and creates the session.
func (o *OIDC) Callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("error") != "" {
		o.fail(w, r, "sign-in was cancelled or refused", http.StatusBadRequest)
		return
	}
	sc, err := r.Cookie(cState)
	if err != nil || sc.Value == "" || subtle.ConstantTimeCompare([]byte(sc.Value), []byte(q.Get("state"))) != 1 {
		o.fail(w, r, "invalid sign-in state, please try again", http.StatusBadRequest)
		return
	}
	nc, nerr := r.Cookie(cNonce)
	pc, perr := r.Cookie(cPKCE)
	if nerr != nil || perr != nil || nc.Value == "" || pc.Value == "" || q.Get("code") == "" {
		o.fail(w, r, "incomplete sign-in, please try again", http.StatusBadRequest)
		return
	}
	o.clearTemp(w)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tok, err := o.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(pc.Value))
	if err != nil {
		o.fail(w, r, "could not complete sign-in with the identity provider", http.StatusBadGateway)
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		o.fail(w, r, "identity provider returned no ID token", http.StatusBadGateway)
		return
	}
	idt, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		o.fail(w, r, "ID token verification failed", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nc.Value)) != 1 {
		o.fail(w, r, "ID token nonce mismatch", http.StatusUnauthorized)
		return
	}
	var claims struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
		Name     string `json:"name"`
	}
	if err := idt.Claims(&claims); err != nil {
		o.fail(w, r, "could not read ID token claims", http.StatusBadGateway)
		return
	}
	email := ""
	if claims.Verified {
		email = strings.ToLower(strings.TrimSpace(claims.Email))
	}
	uid, err := o.svc.UpsertUser(ctx, idt.Issuer+"|"+idt.Subject, email, claims.Name)
	if err != nil {
		o.fail(w, r, "could not save the user", http.StatusInternalServerError)
		return
	}
	granted, err := o.svc.GrantBootstrap(ctx, uid, email, o.admins)
	if err != nil {
		o.fail(w, r, "could not apply bootstrap administrator access", http.StatusInternalServerError)
		return
	}
	token, exp, err := o.svc.CreateSession(ctx, uid)
	if err != nil {
		o.fail(w, r, "could not create a session", http.StatusInternalServerError)
		return
	}
	o.svc.SetCookie(w, token, exp)
	who := email
	if who == "" {
		who = uid
	}
	o.audit(ctx, who, "auth.login", "success", map[string]any{"bootstrapAdminGranted": granted})
	http.Redirect(w, r, "/", http.StatusFound)
}
