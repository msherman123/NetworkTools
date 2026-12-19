"""Certificate store audit: the root and intermediate certificates Windows trusts, and the ones that don't belong.

A rogue root certificate lets whoever holds its private key read HTTPS traffic from this PC or sign code it
trusts. Interception proxies (Fiddler, Burp, mitmproxy, Charles), some antivirus and corporate TLS inspection
products, and adware like Superfish install one. COLLECT reads every store with PowerShell; judge() flags each
certificate on its own (no internet needed). Remove and Move to Untrusted for flagged ones live in auditfix.py."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any

# Store path -> what it means. Root and AuthRoot are trusted roots, CA holds intermediates, TrustedPublisher is
# trusted for code signing (scripts and drivers from those publishers run without a prompt).
STORES = {
    "LocalMachine\\Root": "Trusted root (all users)",
    "CurrentUser\\Root": "Trusted root (your account)",
    "LocalMachine\\AuthRoot": "Windows root program",
    "LocalMachine\\CA": "Intermediate (all users)",
    "CurrentUser\\CA": "Intermediate (your account)",
    "LocalMachine\\TrustedPublisher": "Trusted publisher (all users)",
    "CurrentUser\\TrustedPublisher": "Trusted publisher (your account)",
}

COLLECT = r"""
$stores = @('LocalMachine\Root','CurrentUser\Root','LocalMachine\AuthRoot','LocalMachine\CA','CurrentUser\CA','LocalMachine\TrustedPublisher','CurrentUser\TrustedPublisher')
@(foreach ($s in $stores) {
  Get-ChildItem -Path ("Cert:\" + $s) -ErrorAction SilentlyContinue | ForEach-Object {
    $c = $_
    $bits = 0; try { $bits = $c.PublicKey.Key.KeySize } catch {}
    [pscustomobject]@{
      Store = $s; Subject = $c.Subject; Issuer = $c.Issuer; Thumbprint = $c.Thumbprint;
      FriendlyName = $c.FriendlyName; NotBefore = $c.NotBefore.ToUniversalTime().ToString('o');
      NotAfter = $c.NotAfter.ToUniversalTime().ToString('o'); HasPrivateKey = [bool]$c.HasPrivateKey;
      SigAlg = [string]$c.SignatureAlgorithm.FriendlyName; KeyBits = $bits;
      EKU = @($c.EnhancedKeyUsageList | ForEach-Object { [string]$_.FriendlyName })
    }
  }
}) | ConvertTo-Json -Depth 3
"""

# Names that interception proxies, TLS-inspecting security products and known-bad adware give their roots.
INTERCEPT = [
    ("fiddler", "Fiddler (debugging proxy)"), ("do_not_trust", "Fiddler or Telerik (debugging proxy)"),
    ("portswigger", "Burp Suite (testing proxy)"), ("mitmproxy", "mitmproxy (testing proxy)"),
    ("charles proxy", "Charles (debugging proxy)"), ("superfish", "Superfish adware (known compromised)"),
    ("edellroot", "eDellRoot (known compromised)"), ("dsdtestprovider", "Dell DSDTestProvider (known compromised)"),
    ("privdog", "PrivDog adware (known compromised)"), ("komodia", "Komodia (known compromised)"),
    ("zscaler", "Zscaler (TLS inspection)"), ("netskope", "Netskope (TLS inspection)"),
    ("forcepoint", "Forcepoint (TLS inspection)"), ("websense", "Websense (TLS inspection)"),
    ("bluecoat", "Blue Coat (TLS inspection)"), ("fortinet", "Fortinet (TLS inspection)"),
    ("fortigate", "FortiGate (TLS inspection)"), ("palo alto", "Palo Alto (TLS inspection)"),
    ("sophos", "Sophos (TLS inspection)"), ("kaspersky", "Kaspersky (web scanning)"),
    ("avast", "Avast (web scanning)"), ("avg ", "AVG (web scanning)"), ("eset ssl filter", "ESET (web scanning)"),
    ("bitdefender", "Bitdefender (web scanning)"), ("bullguard", "BullGuard (web scanning)"),
]
# Roots that are known compromised are a problem anywhere; the rest are fine on a managed PC that uses them.
COMPROMISED = ("superfish", "edellroot", "dsdtestprovider", "privdog", "komodia")
ROOT_STORES = ("LocalMachine\\Root", "CurrentUser\\Root")
TRUSTED = ("LocalMachine\\Root", "CurrentUser\\Root", "LocalMachine\\AuthRoot", "LocalMachine\\TrustedPublisher",
           "CurrentUser\\TrustedPublisher")


def cn(dn: str) -> str:
    """The readable name in a distinguished name: CN, else O, else the whole thing."""
    for key in ("CN", "O", "OU"):
        m = re.search(rf"(?:^|,\s*){key}=(\"[^\"]*\"|[^,]*)", dn or "")
        if m:
            return m.group(1).strip().strip('"')
    return (dn or "").strip() or "(no name)"


def _ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


def _microsoft(c: dict[str, Any]) -> bool:
    return "microsoft" in f"{c.get('Subject', '')} {c.get('Issuer', '')}".lower()


def judge(certs: list[dict[str, Any]], *, recent_days: int = 90, now: float | None = None) -> list[dict[str, Any]]:
    """One row per certificate, worst first: status Problem / Check / OK, plus the reasons."""
    now = now or time.time()
    in_program = {c.get("Thumbprint") for c in certs if c.get("Store") == "LocalMachine\\AuthRoot"}
    rows = []
    for c in certs:
        store = c.get("Store") or ""
        text = f"{c.get('Subject', '')} {c.get('Issuer', '')} {c.get('FriendlyName', '')}".lower()
        eku = [str(e) for e in (c.get("EKU") or []) if e]
        start, end = _ts(c.get("NotBefore")), _ts(c.get("NotAfter"))
        bad: list[str] = []
        check: list[str] = []
        info: list[str] = []
        for needle, label in INTERCEPT if store in ROOT_STORES else []:
            if needle in text:
                (bad if needle in COMPROMISED else check).append(
                    f"Belongs to {label}" + ("" if needle in COMPROMISED else ": it can read this PC's HTTPS traffic"))
                break
        if store in ROOT_STORES:
            if c.get("HasPrivateKey"):
                check.append("Its private key is on this PC, which is how interception and test tools sign fake certificates")
            if start and now - start < recent_days * 86400 and not _microsoft(c):
                check.append(f"Issued in the last {recent_days} days")
            if c.get("Thumbprint") not in in_program and not _microsoft(c):
                info.append("Not in Microsoft's root program (added by a program, an administrator or your organisation)")
        if store.endswith("TrustedPublisher"):
            info.append("Code from this publisher runs without a warning")
        if store in TRUSTED and end and end < now:
            info.append("Expired")
        bits = int(c.get("KeyBits") or 0)
        if store in TRUSTED and 0 < bits < 2048 and end and end > now:
            info.append(f"Weak {bits}-bit key")
        if store in TRUSTED and "md5" in str(c.get("SigAlg", "")).lower() and end and end > now:
            info.append("Signed with MD5")
        status = "Problem" if bad else "Check" if check else "OK"
        rows.append({
            "status": status, "name": cn(c.get("Subject", "")), "store": STORES.get(store, store),
            "store_path": store, "issuer": cn(c.get("Issuer", "")),
            "self_signed": (c.get("Subject") or "") == (c.get("Issuer") or ""),
            "expires": (c.get("NotAfter") or "")[:10], "issued": (c.get("NotBefore") or "")[:10],
            "purposes": ", ".join(eku) or "All", "thumbprint": c.get("Thumbprint") or "",
            "why": "; ".join(bad + check + info) or "—", "private_key": bool(c.get("HasPrivateKey")),
        })
    order = {"Problem": 0, "Check": 1, "OK": 2}
    rows.sort(key=lambda r: (order[r["status"]], r["store"], r["name"].lower()))
    return rows
