"""Parsers for the output of Windows and Linux command-line tools. Kept pure so they can be tested."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
MAC = r"[0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5}"
TIME_MS = re.compile(r"time\s*[=<]\s*([\d.]+)\s*ms", re.I)


def parse_ping(output: str) -> dict[str, Any]:
    """Works with English Windows ping and Linux/macOS ping output."""
    times = [float(m) for m in TIME_MS.findall(output)]
    replies = sum(1 for line in output.splitlines() if re.search(r"\bttl=", line, re.I))
    sent = None
    m = re.search(r"Sent = (\d+)", output) or re.search(r"(\d+) packets transmitted", output)
    if m:
        sent = int(m.group(1))
    return {
        "sent": sent,
        "received": replies,
        "loss_pct": round(100 * (1 - replies / sent)) if sent else None,
        "min_ms": min(times) if times else None,
        "avg_ms": round(sum(times) / len(times), 1) if times else None,
        "max_ms": max(times) if times else None,
        "times_ms": times,
    }


def parse_neighbors(output: str) -> list[dict[str, str]]:
    """IP-to-MAC pairs from `arp -a` (Windows) or `ip neigh` (Linux)."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in output.splitlines():
        ip = re.search(rf"\b({IPV4})\b", line)
        mac = re.search(rf"\b({MAC})\b", line)
        if not ip or not mac:
            continue
        mac_norm = mac.group(1).replace("-", ":").upper()
        first = int(mac_norm[:2], 16)
        if mac_norm == "FF:FF:FF:FF:FF:FF" or first & 0x01:  # broadcast / multicast
            continue
        if ip.group(1) in seen:
            continue
        seen.add(ip.group(1))
        out.append({"ip": ip.group(1), "mac": mac_norm})
    return out


def _kv(line: str) -> tuple[str, str] | None:
    if ":" not in line:
        return None
    key, _, value = line.partition(":")
    return key.strip(), value.strip()


def parse_netsh_wlan(output: str) -> list[dict[str, Any]]:
    """Access points from `netsh wlan show networks mode=bssid` (English Windows)."""
    aps: list[dict[str, Any]] = []
    network: dict[str, Any] | None = None
    bss: dict[str, Any] | None = None
    for raw in output.splitlines():
        line = raw.strip()
        m = re.match(r"^SSID \d+\s*:\s*(.*)$", line)
        if m:
            network = {"ssid": m.group(1).strip(), "auth": "", "encryption": ""}
            bss = None
            continue
        if network is None:
            continue
        m = re.match(rf"^BSSID \d+\s*:\s*({MAC})", line)
        if m:
            bss = {**network, "bssid": m.group(1).replace("-", ":").upper(), "signal_pct": None,
                   "radio": "", "band": "", "channel": None}
            aps.append(bss)
            continue
        kv = _kv(line)
        if not kv:
            continue
        key, value = kv
        if bss is None:
            if key == "Authentication":
                network["auth"] = value
            elif key == "Encryption":
                network["encryption"] = value
        else:
            if key == "Signal":
                pct = re.match(r"(\d+)\s*%", value)
                bss["signal_pct"] = int(pct.group(1)) if pct else None
            elif key == "Radio type":
                bss["radio"] = value
            elif key == "Band":
                bss["band"] = value
            elif key == "Channel":
                bss["channel"] = int(value) if value.isdigit() else None
            elif key == "Connected Stations" and value.isdigit():
                bss["stations"] = int(value)
            elif key == "Channel Utilization":
                util = re.search(r"\((\d+)\s*%\)", value)
                if util:
                    bss["utilization_pct"] = int(util.group(1))
    for ap in aps:
        # Windows reports signal quality in percent; this is the common approximation to dBm
        ap["rssi_est"] = round(ap["signal_pct"] / 2 - 100) if ap["signal_pct"] is not None else None
    return aps


def parse_netsh_interfaces(output: str) -> list[dict[str, Any]]:
    """The connected Wi-Fi link from `netsh wlan show interfaces` (English Windows)."""
    out: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw in output.splitlines():
        kv = _kv(raw.strip())
        if not kv:
            continue
        key, value = kv
        if key == "Name":
            cur = {"name": value}
            out.append(cur)
        elif cur is not None:
            k = {"State": "state", "SSID": "ssid", "BSSID": "bssid", "AP BSSID": "bssid", "Radio type": "radio", "Band": "band",
                 "Channel": "channel", "Authentication": "auth", "Cipher": "cipher", "Signal": "signal",
                 "Receive rate (Mbps)": "rx_mbps", "Transmit rate (Mbps)": "tx_mbps", "Description": "description"}.get(key)
            if k:
                if k == "bssid":
                    m = re.search(MAC, raw)
                    value = m.group(0).replace("-", ":").upper() if m else value
                cur[k] = value
    for c in out:
        if "signal" in c:
            m = re.match(r"(\d+)", c["signal"])
            c["signal_pct"] = int(m.group(1)) if m else None
        if str(c.get("channel", "")).isdigit():
            c["channel"] = int(c["channel"])
    return out


def parse_traceroute(output: str) -> list[dict[str, Any]]:
    """Hops from `tracert -d` (Windows) or `traceroute -n` (Linux)."""
    hops = []
    for line in output.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        rest = m.group(2)
        ips = re.findall(rf"\b({IPV4})\b", rest)
        times = [float(t) for t in re.findall(r"<?\s*([\d.]+)\s*ms", rest)]
        if not ips and "*" not in rest:
            continue
        hops.append({
            "hop": int(m.group(1)),
            "address": ips[-1] if ips else None,
            "times_ms": times,
            "avg_ms": round(sum(times) / len(times), 1) if times else None,
            "timed_out": not ips,
        })
    return hops


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Hosts, open ports and OS guesses from `nmap -oX -` output."""
    root = ET.fromstring(xml_text)
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        addr = {a.get("addrtype"): a for a in host.findall("address")}
        ports = []
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            product = " ".join(x for x in [svc.get("product", "") if svc is not None else "",
                                           svc.get("version", "") if svc is not None else ""] if x)
            entry = {
                "port": int(p.get("portid", "0")),
                "protocol": p.get("protocol", ""),
                "service": svc.get("name", "") if svc is not None else "",
                "product": product,
            }
            scripts = [{"id": sc.get("id", ""), "output": (sc.get("output") or "").strip()} for sc in p.findall("script")]
            if scripts:
                entry["scripts"] = scripts
            ports.append(entry)
        osmatch = host.find("os/osmatch")
        hosts.append({
            "ip": addr["ipv4"].get("addr") if "ipv4" in addr else (addr["ipv6"].get("addr") if "ipv6" in addr else None),
            "mac": addr["mac"].get("addr") if "mac" in addr else None,
            "vendor": addr["mac"].get("vendor") if "mac" in addr else None,
            "up": status is not None and status.get("state") == "up",
            "ports": ports,
            "os": osmatch.get("name") if osmatch is not None else None,
            "os_accuracy": int(osmatch.get("accuracy", "0")) if osmatch is not None else None,
        })
    return hosts
