# NetScope

NetScope is a local-first visual command centre for authorised security testing. Its workflow is UI configuration -> visible CLI preview -> explicit operator confirmation -> supervised tool execution -> structured findings.

## Current implementation

- React + TypeScript + Vite visual dashboard.
- Rust + Axum + Tokio backend.
- Local CLI scanner inventory.
- Nmap configuration workspace with target, optional custom ports (Nmap defaults when blank), timing, scan profile and optional OS detection.
- Rust-generated command preview using an executable path and argument vector.
- Explicit confirmation required by the backend before execution.
- Supervised Nmap process with natural completion (no fixed global scan deadline), output capture and a two-scan concurrency limit.
- Nmap XML output capture and parsing into hosts, addresses, hostnames, OS guesses, ports, states and service metadata.
- Persistent JSON scan history restored when the backend starts; raw XML is retained separately from terminal messages and parsed findings.
- Scan registry and live terminal view (frontend polls scan status/output and renders parsed host/service results).
- Target and optional port validation with Rust unit tests, including OS-detection argv coverage.
- Existing Python Wi-Fi telemetry and its tests preserved as legacy/reference code.

## Current scanner support

Nmap is the first executable scanner adapter. Other installed tools are shown in inventory but are not yet executable through the UI.

## Requirements

- Rust stable toolchain and Cargo.
- Node.js 22+ and npm.
- Nmap for the first scanner workflow.

## Run locally

Terminal 1 — Rust backend:

```bash
cd ~/Projects/NetScpe/backend
cargo run
```

Terminal 2 — React frontend:

```bash
cd ~/Projects/NetScpe/frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173

Backend endpoints:
- GET /api/health
- GET /api/tools
- POST /api/nmap/preview
- POST /api/nmap/execute (requires `confirmed: true`)
- GET /api/scans

## Validation

```bash
cd backend && cargo fmt --check && cargo test
cd ../frontend && npm run build
cd .. && .venv/bin/python -m unittest discover -s tests -v
```

## Security design constraints

- Scanner invocation uses a fixed executable path resolved from PATH plus separate arguments. No shell is used.
- Target and optional custom ports are validated server-side; blank ports omit `-p` and use Nmap defaults.
- Execution requires explicit operator confirmation.
- Nmap OS detection performs a `CAP_NET_RAW` preflight (effective backend capability or Nmap file capability) and refuses execution with an actionable error when unavailable; the backend never invokes `sudo` or runs as root.
- Concurrent scan count is bounded; scans are allowed to finish naturally and are not killed by a fixed application-level deadline.
- Only scan targets you own or have explicit permission to test.
- Raw output and parsed findings will remain separate as parsers are added.

## Planned next

- Cancellation and durable scan history.
- Parsed Nmap results and host/port visualisation.
- Adapters for MTR, RustScan, WhatWeb, ffuf, Feroxbuster, Gobuster, Nuclei and Nikto.
- WebSocket event streaming after the polling workflow is stable.
