"""Read-only network inventory helpers with no privileged operations."""
from __future__ import annotations

import json
import platform
import shutil
import socket
import subprocess
from dataclasses import dataclass
from typing import Any


@dataclass
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str


def run_readonly(command: list[str], timeout: float = 4.0) -> CommandResult:
    """Run a fixed system-inspection command without invoking a shell."""
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            check=False, shell=False,
        )
        return CommandResult(command, proc.returncode, proc.stdout, proc.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CommandResult(command, 1, "", str(exc))


def _available_ip_command() -> str | None:
    return shutil.which("ip")


def get_interfaces() -> dict[str, Any]:
    """Return interface addresses and link state using iproute2 when available."""
    ip_cmd = _available_ip_command()
    if not ip_cmd:
        return {"available": False, "interfaces": [], "note": "Install iproute2 for interface details."}

    links = run_readonly([ip_cmd, "-j", "link", "show"])
    addresses = run_readonly([ip_cmd, "-j", "address", "show"])
    if links.returncode or addresses.returncode:
        return {"available": False, "interfaces": [], "error": links.stderr or addresses.stderr}

    try:
        link_rows = json.loads(links.stdout)
        addr_rows = json.loads(addresses.stdout)
    except json.JSONDecodeError:
        return {"available": False, "interfaces": [], "error": "Could not parse iproute2 JSON output."}

    addr_by_index = {row.get("ifindex"): row for row in addr_rows}
    result = []
    for link in link_rows:
        addr_row = addr_by_index.get(link.get("ifindex"), {})
        ips = []
        for info in addr_row.get("addr_info", []):
            local = info.get("local")
            prefix = info.get("prefixlen")
            if local:
                ips.append({
                    "address": local,
                    "prefix": prefix,
                    "family": info.get("family"),
                    "scope": info.get("scope"),
                })
        result.append({
            "name": link.get("ifname"),
            "state": link.get("operstate", "UNKNOWN"),
            "mac": link.get("address"),
            "mtu": link.get("mtu"),
            "addresses": ips,
        })
    return {"available": True, "interfaces": result}


def get_routes() -> dict[str, Any]:
    ip_cmd = _available_ip_command()
    if not ip_cmd:
        return {"available": False, "routes": [], "note": "Install iproute2 for route details."}
    result = run_readonly([ip_cmd, "-j", "route", "show"])
    if result.returncode:
        return {"available": False, "routes": [], "error": result.stderr}
    try:
        return {"available": True, "routes": json.loads(result.stdout)}
    except json.JSONDecodeError:
        return {"available": False, "routes": [], "error": "Could not parse route output."}


def get_neighbors() -> dict[str, Any]:
    ip_cmd = _available_ip_command()
    if not ip_cmd:
        return {"available": False, "neighbors": [], "note": "Install iproute2 for neighbor details."}
    result = run_readonly([ip_cmd, "-j", "neigh", "show"])
    if result.returncode:
        return {"available": False, "neighbors": [], "error": result.stderr}
    try:
        rows = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"available": False, "neighbors": [], "error": "Could not parse neighbor output."}
    neighbors = []
    for row in rows:
        neighbors.append({
            "address": row.get("dst"),
            "interface": row.get("dev"),
            "mac": row.get("lladdr"),
            "state": row.get("state"),
            "router": bool(row.get("router", False)),
        })
    return {"available": True, "neighbors": neighbors}


def resolve_host(host: str) -> dict[str, Any]:
    """Resolve a hostname without sending application traffic to the result."""
    host = host.strip()
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        raise ValueError("Provide a valid hostname or IP address.")
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return {"host": host, "resolved": False, "error": str(exc)}
    addresses = sorted({record[4][0] for record in records})
    return {"host": host, "resolved": True, "addresses": addresses}


def tcp_check(host: str, port: int, timeout: float = 2.0) -> dict[str, Any]:
    """Perform one explicit TCP connect check to a user-selected endpoint."""
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        raise ValueError("Provide a valid hostname or IP address.")
    if not 0.1 <= timeout <= 10:
        raise ValueError("Timeout must be between 0.1 and 10 seconds.")
    started = __import__("time").monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed = (__import__("time").monotonic() - started) * 1000
            return {"host": host, "port": port, "reachable": True, "latency_ms": round(elapsed, 2)}
    except (OSError, TimeoutError) as exc:
        elapsed = (__import__("time").monotonic() - started) * 1000
        return {"host": host, "port": port, "reachable": False,
                "latency_ms": round(elapsed, 2), "error": str(exc)}


def system_summary() -> dict[str, str]:
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "os": platform.system(),
        "release": platform.release(),
        "python": platform.python_version(),
    }


def snapshot() -> dict[str, Any]:
    from .wifi import get_wifi_status

    return {
        "system": system_summary(),
        "interfaces": get_interfaces(),
        "routes": get_routes(),
        "neighbors": get_neighbors(),
        "wifi": get_wifi_status(),
    }
