---
contract: "DOCUMENTATION_CONTRACT.md"
id: "AGENTS"
version: "1.0.0"
owner: "rocksoul-team"
status: "implemented"
last_verified: "2026-12-07"
---
# AGENTS.md

mw-rocksoul-cli — Rocksoul AI command-line interface.

## Exec

| Key | Value |
|---|---|
| Mode | Autonomous. Zero micro-confirmations on safe tasks. |
| Repo | `A-L-L-A-H/mw-rocksoul-cli` · branch `main` |
| Stack | Go |
| Profile | rocksoul |
| Loop | `DISCOVER → PLAN → AUDIT → IMPLEMENT → VERIFY → DOCUMENT → PUSH → EVOLVE` |

## Language Standards

- **gofmt**: `gofmt -w .`
- **go-vet**: `go vet ./...`
- **Dependency auditing**: `go mod tidy` + vulnerability scanning

## Commands

- `go run ./cmd/rocksoul-cli` — start the CLI
- `go test ./...` — run all tests
- `go build ./...` — build the binary

## Documentation

- See `README.md` for CLI overview
- See `docs/` for usage guides

## Forbidden

- Do not expose tokens through command-line arguments
- Do not store credentials in persistent files
- Do not give frontend unrestricted shell execution
