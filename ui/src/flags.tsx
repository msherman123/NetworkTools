import { useEffect, useState } from "react";

/** Country flags and names for addresses on the internet. The flag pictures load once, on first use. */
let table: Record<string, string> | null = null;
let loading: Promise<Record<string, string>> | null = null;
const loadFlags = () => (loading ||= import("./flagdata").then((m) => (table = m.default)));

const names = (() => { try { return new Intl.DisplayNames(undefined, { type: "region" }); } catch { return null; } })();
export const countryName = (cc?: string | null) => {
  if (!cc || !/^[A-Z]{2}$/.test(cc)) return "";
  try { return names?.of(cc) || cc; } catch { return cc; }
};

export function Flag({ cc, size = 12 }: { cc?: string | null; size?: number }) {
  const [, bump] = useState(0);
  useEffect(() => { if (!table && cc) loadFlags().then(() => bump((n) => n + 1)); }, [cc]);
  if (!cc || !/^[A-Z]{2}$/.test(cc)) return null;
  const src = table?.[cc];
  const h = size, w = Math.round(size * 1.5);
  const name = countryName(cc);
  return src
    ? <img className="flag" src={src} width={w} height={h} alt={name} title={name} />
    : <span className="flag flag-cc" style={{ width: w, height: h }} title={name}>{cc}</span>;
}

/** Who owns an address on the internet: flag, network name, and ASN in the tooltip. */
export interface OwnerInfo { asn?: number | null; as_name?: string | null; country?: string | null; prefix?: string | null }
export const ownerLabel = (o?: OwnerInfo | null) => (o ? o.as_name || (o.asn ? `AS${o.asn}` : "") : "");
export const ownerTitle = (o?: OwnerInfo | null) => (o ? [countryName(o.country), o.as_name, o.asn ? `AS${o.asn}` : "", o.prefix].filter(Boolean).join(" · ") : "");

export function Owner({ o, max = 200, asn }: { o?: OwnerInfo | null; max?: number; asn?: boolean }) {
  if (!o || (!o.country && !ownerLabel(o))) return <span className="muted">—</span>;
  return (
    <span className="owner" title={ownerTitle(o)} style={{ maxWidth: max }}>
      <Flag cc={o.country} />
      <span className="ellipsis">{ownerLabel(o) || countryName(o.country)}{asn && o.asn ? ` · AS${o.asn}` : ""}</span>
    </span>
  );
}
