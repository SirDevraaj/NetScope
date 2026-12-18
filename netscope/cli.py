"""Command-line interface for NetScope."""
from __future__ import annotations

import argparse
import json
import sys
from .core import get_interfaces, get_neighbors, get_routes, resolve_host, snapshot, tcp_check
from .wifi import get_wifi_status


def emit(payload: object, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    if isinstance(payload, dict):
        for key, value in payload.items():
            print(f"\n{key.replace('_', ' ').title()}")
            if isinstance(value, (dict, list)):
                print(json.dumps(value, indent=2))
            else:
                print(value)
    else:
        print(payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscope",
        description="Local-first network visibility and diagnostics.",
        epilog="Inventory commands are read-only. tcp-check makes one explicit connection to the endpoint you specify.",
    )
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Show a summary of this machine and its network state")
    sub.add_parser("interfaces", help="List local network interfaces and addresses")
    sub.add_parser("routes", help="Show the local routing table")
    sub.add_parser("neighbors", help="Show the local ARP/neighbor cache")
    sub.add_parser("wifi", help="Show current Wi-Fi signal, noise, SNR and link telemetry")
    dns = sub.add_parser("resolve", help="Resolve a hostname")
    dns.add_argument("host")
    check = sub.add_parser("tcp-check", help="Check one explicitly selected TCP endpoint")
    check.add_argument("host")
    check.add_argument("port", type=int)
    check.add_argument("--timeout", type=float, default=2.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "status":
            result = snapshot()
        elif args.command == "interfaces":
            result = get_interfaces()
        elif args.command == "routes":
            result = get_routes()
        elif args.command == "neighbors":
            result = get_neighbors()
        elif args.command == "wifi":
            result = get_wifi_status()
        elif args.command == "resolve":
            result = resolve_host(args.host)
        elif args.command == "tcp-check":
            result = tcp_check(args.host, args.port, args.timeout)
        else:
            parser.error("Unknown command")
            return 2
        emit(result, args.json)
        return 0
    except ValueError as exc:
        print(f"netscope: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
