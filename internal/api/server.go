// Package api exposes HTTP endpoints. WebSocket streaming arrives in M1.
package api

import (
	"encoding/json"
	"net/http"

	"github.com/TeoPasc/bridge/internal/mapper"
)

const placeholder = `<!doctype html><meta charset="utf-8"><title>Bridge</title>
<body style="font-family:sans-serif;padding:2rem">
<h1>Bridge</h1><p>Demo server is running. Try <a href="/api/state">/api/state</a>.</p></body>`

func NewMux(entities []mapper.Entity) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(entities)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(placeholder))
	})
	return mux
}
