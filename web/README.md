# Web UI

Planned stack: Vite, React, TypeScript, with PixiJS for the cockpit window.
Source folders: `src/bridge` (window renderer), `src/stations`, `src/engineering` (raw view), `src/api` (WebSocket client).
The build output will be embedded in the Go binary with `go:embed`.
