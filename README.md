# NetScope

NetScope is a local-first network visibility and diagnostics toolkit. This reconstructed MVP focuses on giving an operator a reliable picture of the current Linux host's network configuration before adding active discovery features.

## Current capabilities

- Local system and host summary.
- Network interface inventory (addresses, link state, MAC and MTU).
- Local routing table inspection.
- Local ARP/neighbor cache inspection.
- Wi-Fi telemetry: SSID, frequency, RSSI, noise floor, SNR, bitrate and station counters when the driver exposes them.
- Shannon-Hartley theoretical capacity estimate when channel width and SNR are both available.
- DNS resolution for a supplied hostname.
- One explicit TCP connectivity check to a user-selected host and port.
- Human-readable and JSON output.
- Unit tests for input validation and connectivity behavior.

## Safety and operating model

The default inventory commands are read-only and inspect local operating-system state. NetScope does not perform subnet sweeps, exploit checks, credential testing, packet injection, or persistent background collection. The TCP check makes exactly one connection to the endpoint explicitly supplied by the operator. Only run checks against systems you own or are authorized to test.

## Requirements

- Python 3.10+
- Linux recommended
- `iproute2` for rich interface, route, and neighbor details

No third-party Python runtime dependencies are required.

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Usage

```bash
netscope status
netscope interfaces
netscope routes
netscope neighbors
netscope wifi
netscope resolve example.com
netscope tcp-check 127.0.0.1 22
netscope --json status
```

Without installing, run `python -m netscope.cli` from the project root.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Project status

Version 0.1.0 — reconstructed starting point. The original NetScope specification and source repository were not present in the accessible local projects or Replit app list, so this implementation is a clean MVP reconstruction, not a recovered copy.
