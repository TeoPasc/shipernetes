# Shipernetes

A Kubernetes management UI styled as a spaceship command deck. Fun to use, honest about what is really happening in your cluster.

> Status: early. Milestones M1.1 (foundation) and M1.3 (sign-in and permissions) are in place. Kubernetes connectivity arrives in M1.2, so today the app shows either simulated demo data or a clear "not configured" state.

## Try it

```
go run ./cmd/shipernetes --demo
# open http://localhost:8080
```

Without `--demo` the app starts in the "not configured" state and shows no cluster data. Copy `config.example.yaml` to `config.yaml` and pass `--config config.yaml` to add integrations.

## Checks

```
go vet ./...
go test ./...
go run ./cmd/shipernetes audit verify
```

`audit verify` checks that the audit log has not been altered.

## Roadmap

See `docs/ROADMAP.md`.

## License

Apache-2.0
