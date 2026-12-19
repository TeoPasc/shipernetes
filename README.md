# Shipernetes

A Kubernetes management UI styled as a spaceship cockpit. Fun to use, honest about what is really happening in your cluster.

- **Bridge view:** the cluster as a ship (nodes are decks, pods are crew).
- **Engineering view:** the real names and details, one toggle away.
- **Damage control:** incident diagnosis with evidence-backed findings.
- **Ship's log:** event timeline with replay.

> Status: early skeleton (milestone M0). Demo mode only.

## Try it

```
go run ./cmd/shipernetes --demo
# open http://localhost:8080
```

On Linux and macOS you can also use `make run-demo`.

## Roadmap

1. M0: skeleton, demo mode and cockpit page
2. M1: live read-only view of one cluster
3. M2: Damage control with three rules (OOM, image pull, probe failure)
4. M3: event store, Ship's log and replay
5. M4: action gateway with dry-run, confirm and audit
6. M5: incident reports and drill mode

## License

Apache-2.0
