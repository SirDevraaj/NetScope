"""Read-only Wi-Fi telemetry collected through iw (when available)."""
from __future__ import annotations

import math
import re
import shutil
from typing import Any

from .core import run_readonly


_IFACE_RE = re.compile(r"^\s*Interface\s+([A-Za-z0-9_.-]+)\s*$", re.MULTILINE)
_WIDTH_RE = re.compile(r"\b(20|40|80|160|320)\s*MHz\b", re.IGNORECASE)
_WIDTH_INFO_RE = re.compile(r"\bwidth:\s*(20|40|80|160|320)\s*MHz\b", re.IGNORECASE)


def parse_interfaces(output: str) -> list[str]:
    """Extract wireless interface names from iw dev output."""
    return _IFACE_RE.findall(output)


def parse_link(output: str) -> dict[str, Any]:
    """Parse iw link output without assuming every field is present."""
    if "Not connected." in output:
        return {"connected": False}
    result: dict[str, Any] = {"connected": False}
    patterns = {
        "ssid": r"^\s*SSID:\s*(.*?)\s*$",
        "frequency_mhz": r"^\s*freq:\s*(\d+)\s*$",
        "signal_dbm": r"^\s*signal:\s*(-?\d+)\s*dBm\s*$",
        "rx_bitrate": r"^\s*rx bitrate:\s*(.*?)\s*$",
        "tx_bitrate": r"^\s*tx bitrate:\s*(.*?)\s*$",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, output, re.MULTILINE)
        if match:
            value = match.group(1)
            if key in ("frequency_mhz", "signal_dbm"):
                result[key] = int(value)
            else:
                result[key] = value
    result["connected"] = bool(result.get("ssid") or result.get("frequency_mhz"))
    return result


def parse_bandwidth(output: str) -> int | None:
    """Parse a channel width or width token from iw output."""
    match = _WIDTH_INFO_RE.search(output) or _WIDTH_RE.search(output)
    return int(match.group(1)) if match else None


def parse_noise(output: str) -> int | None:
    """Return noise for the survey frequency marked as in use."""
    in_use = False
    for line in output.splitlines():
        if "frequency:" in line:
            in_use = "[in use]" in line
        elif in_use:
            match = re.search(r"noise:\s*(-?\d+)\s*dBm", line)
            if match:
                return int(match.group(1))
    return None


def parse_station(output: str) -> dict[str, Any]:
    """Parse optional station counters and signal/rate telemetry."""
    result: dict[str, Any] = {}
    fields = {
        "signal_avg_dbm": (r"signal avg:\s*(-?\d+)", int),
        "signal_dbm": (r"signal:\s*(-?\d+)", int),
        "rx_bytes": (r"rx bytes:\s*(\d+)", int),
        "tx_bytes": (r"tx bytes:\s*(\d+)", int),
        "rx_packets": (r"rx packets:\s*(\d+)", int),
        "tx_packets": (r"tx packets:\s*(\d+)", int),
        "rx_bitrate": (r"rx bitrate:\s*(.+)", str),
        "tx_bitrate": (r"tx bitrate:\s*(.+)", str),
    }
    for key, (pattern, cast) in fields.items():
        match = re.search(pattern, output)
        if match:
            result[key] = cast(match.group(1).strip())
    return result


def _capacity_mbps(bandwidth_mhz: int | None, snr_db: int | None) -> float | None:
    if bandwidth_mhz is None or snr_db is None:
        return None
    snr_linear = 10.0 ** (snr_db / 10.0)
    return round(bandwidth_mhz * math.log2(1.0 + snr_linear), 3)


def get_wifi_status() -> dict[str, Any]:
    """Collect one-shot wireless telemetry; does not change radio state."""
    iw = shutil.which("iw")
    if not iw:
        return {
            "available": False,
            "interfaces": [],
            "note": "The iw utility is not installed; install iw for Wi-Fi telemetry.",
        }

    discovered = run_readonly([iw, "dev"])
    if discovered.returncode:
        return {"available": False, "interfaces": [], "error": discovered.stderr.strip()}

    names = parse_interfaces(discovered.stdout)
    interfaces = []
    for name in names:
        link = run_readonly([iw, "dev", name, "link"])
        radio_info = run_readonly([iw, "dev", name, "info"])
        survey = run_readonly([iw, "dev", name, "survey", "dump"])
        station = run_readonly([iw, "dev", name, "station", "dump"])

        info = parse_link(link.stdout) if link.returncode == 0 else {"connected": False}
        noise = parse_noise(survey.stdout) if survey.returncode == 0 else None
        station_info = parse_station(station.stdout) if station.returncode == 0 else {}

        rate_text = " ".join(str(info.get(k, "")) for k in ("rx_bitrate", "tx_bitrate"))
        bandwidth = parse_bandwidth(radio_info.stdout) if radio_info.returncode == 0 else None
        if bandwidth is None:
            bandwidth = parse_bandwidth(rate_text)
        signal = info.get("signal_dbm", station_info.get("signal_avg_dbm", station_info.get("signal_dbm")))
        snr = signal - noise if signal is not None and noise is not None else None

        interfaces.append({
            "name": name,
            **info,
            "noise_dbm": noise,
            "snr_db": snr,
            "bandwidth_mhz": bandwidth,
            "shannon_capacity_mbps": _capacity_mbps(bandwidth, snr),
            "station": station_info,
        })

    return {"available": True, "interfaces": interfaces}
