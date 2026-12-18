# NetScope

NetScope is a local-first visual command centre for authorised security testing. It combines passive domain intelligence with operator-confirmed network assessment workflows.

## Current implementation

- React + TypeScript + Vite dashboard with a dark green operations-console theme.
- Rust + Axum + Tokio backend.
- Local CLI inventory for Nmap, MTR, RustScan, ffuf, Feroxbuster, Gobuster, Nuclei, WhatWeb and Nikto.
- Unified Recon accepts HTTP(S) URLs or hostnames, normalises the hostname, queries A/AAAA/CNAME/MX/NS/TXT/SOA DNS records with `dig`, and retrieves bounded WHOIS output.
- Unified Recon is passive lookup only. It does not automatically launch active scanners.
- Nmap workspace: validated target/ports, scan profiles, timing, optional OS detection, generated command preview, explicit confirmation, supervised process execution and XML parsing.
- RustScan workspace: bounded batch size, timeout and retry settings, generated command preview, explicit confirmation and greppable port parsing. Automatic Nmap chaining is disabled.
- MTR workspace: bounded report cycles and probe interval, generated command preview, explicit confirmation and captured hop/latency/packet-loss report.
- Shared supervised process execution, two-scan concurrency limit and persistent JSON scan history.
- Legacy Python Wi-Fi telemetry and tests preserved.

## Install on Debian, Linux Mint, Ubuntu or Arch/Omarchy

Clone the repository, enter it, and run the bootstrap installer:

```bash
git clone https://github.com/SirDevraaj/NetScope.git
cd NetScope
chmod +x setup.sh launch.sh
./setup.sh
./launch.sh
```

`setup.sh` detects the distribution and uses APT (Debian/Ubuntu/Linux Mint) or pacman (Arch/Omarchy). It installs build dependencies, Rust, a Vite-compatible Node.js runtime, scanner packages and missing official scanner release binaries, then builds the backend and frontend. Existing scanner binaries are left in place. Package installation may ask for your sudo password.

`launch.sh` starts the backend and frontend on loopback only. Keep that terminal open; press Ctrl+C to stop both services. Open http://127.0.0.1:5173. Runtime logs are written to `data/logs/` and scan history remains under `data/history/`.

The installer requires an internet connection and x86_64 Linux. It does not configure firewall rules, enable remote access, run NetScope as root, or grant scanner capabilities automatically. If a distribution repository does not provide a scanner package, the installer reports it rather than silently claiming it was installed.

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

## Backend endpoints

- GET `/api/health`
- GET `/api/tools`
- POST `/api/recon/resolve` — passive DNS + WHOIS lookup; JSON body: `{"url":"https://example.com"}`
- POST `/api/nmap/preview`
- POST `/api/nmap/execute` (requires `confirmed: true`)
- POST `/api/rustscan/preview`
- POST `/api/rustscan/execute` (requires `confirmed: true`)
- POST `/api/mtr/preview`
- POST `/api/mtr/execute` (requires `confirmed: true`)
- GET `/api/scans`

## Validation

```bash
cd backend && cargo fmt --check && cargo test
cd ../frontend && npm run build
cd .. && .venv/bin/python -m unittest discover -s tests -v
```

## Security constraints

- Tool execution uses fixed executable paths and separate argument vectors; no shell interpolation.
- Active scanner execution requires explicit operator confirmation.
- Target input is validated server-side and command parameters are bounded.
- No implicit privilege escalation; NetScope never invokes sudo or runs as root.
- Concurrent scan count is bounded. Scans may finish naturally; no arbitrary global scan deadline is imposed.
- WHOIS lookup has a 10-second application timeout; DNS queries use bounded resolver timeouts.
- Only assess targets you own or have explicit permission to test.

## Planned next

- Engagement-level target scope and asset inventory.
- Dependency-aware scanner orchestration with per-tool approvals.
- Normalised findings, host/service graph and consolidated HTML reporting.
- Cancellation, WebSocket event streaming and richer scan history.
- Remaining tool adapters: WhatWeb, ffuf, Feroxbuster, Gobuster, Nuclei and Nikto.
