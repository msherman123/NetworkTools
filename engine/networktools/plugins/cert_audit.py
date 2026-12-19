"""Certificate store audit (This PC)."""

from __future__ import annotations

from typing import Any

from .. import auditfix, certaudit, config
from . import register
from .base import Field, Tool


class CertAudit(Tool):
    id = "cert_audit"
    name = "Certificate store audit"
    tagline = "Find root certificates that let someone read this PC's HTTPS traffic or sign code it trusts."
    section = "thispc"
    order = 35
    category = "This PC"
    icon = "lock"
    windows_only = True
    view = "certaudit"
    description = ("Lists the root, intermediate and trusted-publisher certificates Windows trusts, for all users and your "
                   "account, and flags interception proxies, known-compromised roots, roots whose private key is on this PC "
                   "and ones issued recently. A flagged certificate can be removed or moved to the Untrusted store (exported "
                   "first so it can be undone; the all-users stores need administrator rights).")
    basic = ["recent_days", "show_all"]
    fields = [
        Field("recent_days", "Flag roots issued in the last N days", "int", 90),
        Field("show_all", "List every certificate, not only roots and publishers", "bool", False,
              help="Adds intermediates and the Windows root program list (several hundred entries)."),
    ]

    async def run(self, ctx, params: dict[str, Any]) -> str:
        days = max(1, min(int(params.get("recent_days") or 90), 3650))
        await ctx.progress(0, 2, "Reading certificate stores")
        certs = await ctx.powershell(certaudit.COLLECT, timeout=120)
        rows = auditfix.annotate_certs(certaudit.judge(certs, recent_days=days))
        trusted = [r for r in rows if r["store_path"] in certaudit.ROOT_STORES or r["store_path"].endswith("TrustedPublisher")]
        await ctx.progress(1, 2, "Checking each certificate")
        bad = sum(r["status"] == "Problem" for r in trusted)
        check = sum(r["status"] == "Check" for r in trusted)
        cols = [{"key": "status", "label": "Status", "kind": "status"}, {"key": "name", "label": "Certificate"},
                {"key": "store", "label": "Store"}, {"key": "why", "label": "Why"}, {"key": "issuer", "label": "Issued by"},
                {"key": "issued", "label": "Issued"}, {"key": "expires", "label": "Expires"},
                {"key": "purposes", "label": "Trusted for"}, {"key": "thumbprint", "label": "Thumbprint"}]
        flagged = [r for r in trusted if r["status"] != "OK"]
        summary = [{"field": "Trusted roots", "value": str(sum(r["store_path"] in certaudit.ROOT_STORES for r in rows))},
                   {"field": "Trusted publishers", "value": str(sum(r["store_path"].endswith("TrustedPublisher") for r in rows))},
                   {"field": "Problems", "value": str(bad)}, {"field": "To check", "value": str(check)},
                   {"field": "Not in Microsoft's root program", "value": str(sum("root program" in r["why"] for r in trusted))},
                   {"field": "Where to remove one", "value": "Here (Remove or Move to Untrusted on a flagged row), or certlm.msc / certmgr.msc"}]
        await ctx.table("Summary", [{"key": "field", "label": "Item"}, {"key": "value", "label": "Value"}], summary, hidden=True)
        await ctx.table(f"Flagged ({len(flagged)})", cols, flagged, hidden=True)
        await ctx.table(f"Trusted roots and publishers ({len(trusted)})", cols, trusted, hidden=True)
        rest = [r for r in rows if r not in trusted] if params.get("show_all") else []
        if rest:
            await ctx.table(f"Intermediates and root program ({len(rest)})", cols, rest, hidden=True)
        await ctx.data("certaudit", {"certs": trusted, "rest": rest, "admin": config.is_admin(), "recent_days": days,
                                     "roots": sum(r["store_path"] in certaudit.ROOT_STORES for r in rows),
                                     "publishers": sum(r["store_path"].endswith("TrustedPublisher") for r in rows)})
        await ctx.progress(2, 2, "Done")
        if not bad and not check:
            return f"All {len(trusted)} trusted roots and publishers look normal"
        parts = [f"{bad} problem{'s' if bad != 1 else ''}" if bad else "", f"{check} to check" if check else ""]
        return ", ".join(p for p in parts if p) + f" among {len(trusted)} trusted roots and publishers"


register(CertAudit())
