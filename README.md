# WayBackHome Encrypted Relay Server

Lightweight end-to-end encrypted WebSocket + HTTPS relay server (Dart AOT native executable, <30 MB RAM).

## Container Environment Variables
- `TLS`: `proxy` (default in root `Dockerfile`, behind PaaS HTTPS ingress) or `on` (standalone self-signed TLS)
- `PORT`: `8080` (default when `TLS=proxy`)
- `CREATE_KEY`: Fixed pairing secret (enables stateless self-healing across container restarts)
- `RETENTION_DAYS`: `30` (default)
