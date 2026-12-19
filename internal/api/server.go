// Package api exposes HTTP endpoints. WebSocket streaming arrives in M1.
package api

import (
	"encoding/json"
	"net/http"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/mapper"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/web"
)

func NewMux(entities []mapper.Entity) http.Handler {
	if entities == nil {
		entities = []mapper.Entity{}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(entities)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(web.Index)
	})
	return mux
}
