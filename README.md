# NetScope

NetScope is a local-first visual command centre for authorised security testing. The intended model is UI configuration -> visible CLI preview -> explicit operator confirmation -> supervised tool execution -> structured findings.

## Current milestone

The first web application slice is running:

- React + TypeScript + Vite dashboard.
- Rust + Axum + Tokio backend.
- Read-only local scanner inventory.
- Backend health endpoint and 10-second dashboard polling.
- Existing Python Wi-Fi telemetry and tests preserved as legacy/reference code.

The current backend does **not** execute scanners yet. Scanner execution, command previews, WebSocket event streaming, target scope enforcement, parsers and history will be added in later milestones.

## Requirements

- Rust stable toolchain and Cargo.
- Node.js 22+ and npm.
- Linux utilities are discovered through PATH.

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
- GET http://127.0.0.1:8787/api/health
- GET http://127.0.0.1:8787/api/tools

## Build checks

```bash
cd backend && cargo check
cd ../frontend && npm run build
cd .. && .venv/bin/python -m unittest discover -s tests -v
```

## Security design constraints

- Scanner adapters will use executable paths plus argument vectors, never shell interpolation.
- Every operation must be explicitly scoped to an authorised target.
- The UI must show an exact command preview before execution.
- Long-running processes must be supervised, cancellable and resource-limited.
- Raw process output and parsed findings remain separate.
