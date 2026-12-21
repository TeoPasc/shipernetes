package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/api"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/audit"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/auth"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/config"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/demo"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/integrations"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/mapper"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

func main() {
	if len(os.Args) > 2 && os.Args[1] == "audit" && os.Args[2] == "verify" {
		os.Exit(auditVerify(os.Args[3:]))
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("shipernetes", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.yaml (optional)")
	addr := fs.String("addr", "", "listen address, overrides the config file")
	useDemo := fs.Bool("demo", false, "simulation mode: serve fake cluster data")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		return 1
	}
	if *addr != "" {
		cfg.Server.Addr = *addr
		if err := cfg.Validate(); err != nil {
			fmt.Fprintln(os.Stderr, "config error:", err)
			return 1
		}
	}
	st, err := store.Open(cfg.Store.Path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "store error:", err)
		return 1
	}
	defer st.Close()
	al := audit.New(st)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	secureCookies := strings.HasPrefix(cfg.Auth.OIDC.RedirectURL, "https://")
	sessions := auth.NewService(st, time.Duration(cfg.Auth.SessionHours)*time.Hour, secureCookies)
	var authn auth.Authenticator = auth.LocalAdmin{}
	var oidcHandler *auth.OIDC
	if cfg.Auth.Mode == "oidc" {
		secret, err := integrations.EnvFileResolver{}.Resolve(cfg.Auth.OIDC.ClientSecretRef)
		if err != nil {
			fmt.Fprintln(os.Stderr, "auth error:", err)
			return 1
		}
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		oidcHandler, err = auth.NewOIDC(dctx, cfg.Auth.OIDC.Issuer, cfg.Auth.OIDC.ClientID, secret, cfg.Auth.OIDC.RedirectURL, sessions, cfg.Auth.BootstrapAdmins)
		cancel()
		if err != nil {
			fmt.Fprintln(os.Stderr, "auth error:", err)
			return 1
		}
		oidcHandler.Audit = func(ctx context.Context, actor, action, target, outcome string, detail map[string]any) {
			if _, err := al.Append(ctx, actor, action, target, outcome, detail); err != nil {
				slog.Warn("audit write failed", "action", action, "error", err)
			}
		}
		authn = sessions
	}

	reg := integrations.NewRegistry()
	integrations.RegisterBuiltins(reg)
	mgr := integrations.NewManager(st, reg, integrations.EnvFileResolver{}, integrations.Options{})
	defer mgr.Close()
	for _, ic := range cfg.Integrations {
		cj, err := json.Marshal(ic.Config)
		if err != nil {
			fmt.Fprintf(os.Stderr, "integration %q: invalid config: %v\n", ic.ID, err)
			return 1
		}
		if string(cj) == "null" {
			cj = []byte("{}")
		}
		if err := mgr.Add(ctx, store.IntegrationRecord{ID: ic.ID, Kind: ic.Kind, Name: ic.Name, ConfigJSON: string(cj), SecretRef: ic.SecretRef, Enabled: true}); err != nil {
			fmt.Fprintf(os.Stderr, "integration %q: %v\n", ic.ID, err)
			return 1
		}
	}
	if err := mgr.Load(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "integrations error:", err)
		return 1
	}
	go mgr.Run(ctx)

	mode, msg := "not_configured", "No cluster is connected. Kubernetes connectivity arrives in milestone M1.2. Run with --demo to explore simulated data."
	entities := func() []mapper.Entity { return nil }
	if *useDemo {
		ents := demo.Entities()
		mode, msg = "simulation", "Showing simulated demo data, not a real cluster."
		entities = func() []mapper.Entity { return ents }
	}
	envs := map[string]string{}
	for _, c := range cfg.Clusters {
		envs[c.Name] = c.Environment
	}

	handler := api.NewMux(api.Deps{
		Entities: entities, Mode: mode, Message: msg, AuthMode: cfg.Auth.Mode,
		EnvOf: func(cluster string) string { return envs[cluster] },
		Store: st, Integrations: mgr, Registry: reg, Audit: al,
		Authn: authn, Sessions: sessions, OIDC: oidcHandler,
	})
	srv := &http.Server{Addr: cfg.Server.Addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}

	if _, err := al.Append(ctx, "system", "server.start", "", "success", map[string]any{"mode": mode, "addr": cfg.Server.Addr}); err != nil {
		slog.Warn("audit write failed", "error", err)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Printf("Shipernetes listening on http://%s (%s mode, auth %s)\n", cfg.Server.Addr, mode, cfg.Auth.Mode)

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "server error:", err)
			return 1
		}
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
		if _, err := al.Append(context.Background(), "system", "server.stop", "", "success", nil); err != nil {
			slog.Warn("audit write failed", "error", err)
		}
	}
	return 0
}

// auditVerify implements "shipernetes audit verify [--config path]".
func auditVerify(args []string) int {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.yaml (optional)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		return 1
	}
	if _, err := os.Stat(cfg.Store.Path); err != nil {
		fmt.Fprintf(os.Stderr, "no database found at %s\n", cfg.Store.Path)
		return 1
	}
	st, err := store.Open(cfg.Store.Path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "store error:", err)
		return 1
	}
	defer st.Close()
	res, err := audit.New(st).Verify(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify error:", err)
		return 1
	}
	if !res.OK {
		fmt.Printf("AUDIT LOG BROKEN at record %d: %s (checked %d)\n", res.BrokenSeq, res.Reason, res.Checked)
		return 1
	}
	fmt.Printf("Audit log OK: %d records checked. Head hash: %s\n", res.Checked, res.HeadHash)
	return 0
}
