import { AddrMenu, addrKind, DataGrid } from "./grid";
import { Chip } from "./ui";

const flag = (cc?: string | null) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "");

/** Lookup comparison and propagation results. */
export function DnsView({ d }: { d: any }) {
  const many = d.rows.length > 1;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {many && (
        <div className="statrow">
          <div><b>{d.mode === "propagation" ? `${d.agree} of ${d.total}` : `${d.agree} of ${d.rows.length}`}</b>
            <small>{d.mode === "propagation" ? "public resolvers match the authoritative answer" : "resolvers agree"}</small></div>
          <div><b className="mono" style={{ fontSize: "var(--fs-body)" }}>{d.common ? d.common.slice(0, 3).join(", ") + (d.common.length > 3 ? " …" : "") : "—"}</b>
            <small>{d.mode === "propagation" ? "authoritative answer" : "most common answer"}</small></div>
        </div>
      )}
      <DataGrid id={`dns-${d.mode}`} rows={d.rows} rowClass={(r: any) => (r.differs ? "warnrow" : "")} search={d.rows.length > 12}
        cols={[
          { key: "resolver", label: "Resolver", value: (r: any) => r.resolver, addr: false, render: (r: any) => (
            <span className="addrcell"><span className="stack"><b style={{ fontWeight: 600 }}>{r.resolver}</b><small className="mono">{r.ip}</small></span><AddrMenu value={r.ip} kind="ip" /></span>) },
          ...(d.mode === "propagation" ? [{ key: "where", label: "Where", render: (r: any) => r.where === "Authoritative" ? <Chip sm tone="accent">Authoritative</Chip> : <>{flag(r.where)} {r.where}</> }] : []),
          { key: "values", label: `Answer (${d.rtype})`, value: (r: any) => r.values.join(" "), addr: false, render: (r: any) => (
            <span className="mono" style={{ fontSize: "var(--fs-caption)" }}>{r.values.length ? r.values.map((v: string, j: number) => <div key={j} className="addrcell">{v}{addrKind(v) === "ip" && <AddrMenu value={v} kind="ip" />}</div>) : <span className="muted">{r.status}{r.error ? `: ${r.error}` : ""}</span>}</span>) },
          { key: "ttl", label: "TTL", num: true },
          { key: "ms", label: "Time", num: true, render: (r: any) => (r.ms !== null && r.ms !== undefined ? `${r.ms} ms` : "—") },
          ...(many ? [{ key: "status", label: "Status", value: (r: any) => (r.differs ? "Different" : r.status), render: (r: any) => r.status === "ok" || !["timed out", "error", "refused or failed"].includes(r.status) ? (r.differs ? <Chip sm tone="warn">Different</Chip> : <Chip sm tone="ok">Match</Chip>) : <Chip sm tone="bad">{r.status}</Chip> }] : []),
        ]} />
    </div>
  );
}

export function DnsLeakView({ d }: { d: any }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {d.verdict && <div className="banner warn"><span className="grow">{d.verdict}</span></div>}
      <div>
        <DataGrid id="dnsleak-resolvers" rows={d.resolvers} title={`Resolvers that carried your lookups out (${d.rounds} rounds)`}
          empty="No answer from Akamai or Google. DNS to the internet may be blocked."
          cols={[
            { key: "ip", label: "Resolver address", addr: "ip" },
            { key: "as_name", label: "Run by", value: (r: any) => r.as_name || "", render: (r: any) => <>{r.as_name || "—"}{r.asn ? <small className="muted"> · AS{r.asn}</small> : null}</> },
            { key: "country", label: "Country", render: (r: any) => <>{flag(r.country)} {r.country || "—"}</> },
            { key: "hits", label: "Seen", num: true },
            { key: "via", label: "Seen by", value: (r: any) => r.via.join(", ") },
          ]} />
      </div>
      {d.adapters.length > 0 && (
        <div>
          <DataGrid id="dnsleak-adapters" rows={d.adapters} title="DNS servers set on each adapter"
            cols={[
              { key: "Interface", label: "Adapter", addr: false, render: (a: any) => <span className="stack"><b style={{ fontWeight: 600 }}>{a.Interface}</b><small>{a.Description}</small></span> },
              { key: "Family", label: "Family" },
              { key: "Servers", label: "DNS servers", mono: true, value: (a: any) => (Array.isArray(a.Servers) ? a.Servers : [a.Servers]).join(", ") },
              { key: "Status", label: "Status", render: (a: any) => <>{d.vpn.includes(a.Interface) ? <Chip sm tone="accent">VPN</Chip> : null} {a.Status || "—"}</> },
            ]} />
        </div>
      )}
      <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>On a VPN, every resolver above should belong to your VPN provider. If you see your ISP, DNS is leaking outside the tunnel.</div>
    </div>
  );
}
