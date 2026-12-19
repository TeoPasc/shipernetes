package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/api"
	"github.com/YOUR_GITHUB_USER/shipernetes/internal/demo"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	useDemo := flag.Bool("demo", true, "serve fake cluster data (live mode arrives in milestone M1)")
	flag.Parse()

	if !*useDemo {
		log.Fatal("live cluster mode is not implemented yet (milestone M1); run with --demo")
	}

	handler := api.NewMux(demo.Entities())
	log.Printf("Shipernetes listening on http://localhost%s (demo mode)", *addr)
	log.Fatal(http.ListenAndServe(*addr, handler))
}
