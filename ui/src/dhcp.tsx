import { DataGrid } from "./grid";
import { Chip, Collapsible, Tile } from "./ui";

// DHCP tester results: findings first (rogue servers, no answer), then one card per server with what it offers,
// and every option in a collapsible table.

const TONE: Record<string, "ok" | "warn" | "bad"> = { ok: "ok", warn: "warn", bad: "bad" };

export function DhcpView({ d }: { d: any }) {
  if (!d) return null;
  const offers: any[] = d.offers || [];
  const servers = new Set(offers.map((o) => o.server));
  const rogue = (o: any) => (d.expected?.length ? !d.expected.includes(o.server) : servers.size > 1);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="statrow" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(200px, 1fr))" }}>
        <div><b>{servers.size}</b><small>{servers.size === 1 ? "server answered" : "servers answered"}</small></div>
        <div><b className="ellipsis">{d.interface}</b><small>sent from</small></div>
        <div><b className="mono">{d.mac}</b><small>client MAC used</small></div>
      </div>
      {(d.findings || []).map((f: any, i: number) => (
        <div key={i} className={`banner ${f.level === "ok" ? "accent" : f.level}`}><span className="grow">{f.text}</span></div>
      ))}
      {offers.length > 0 && (
        <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 520px), 1fr))" }}>
          {offers.map((o) => (
            <section key={o.server} className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="row" style={{ gap: 12 }}>
                <Tile icon="router" size={32} tone={rogue(o) ? "bad" : "ok"} />
                <div className="grow">
                  <b className="mono" style={{ fontSize: "var(--fs-title)" }}>{o.server}</b>
                  <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{o.relay ? `via relay ${o.relay}` : `answered in ${o.received_ms} ms`}{o.source !== o.server ? ` · from ${o.source}` : ""}</div>
                </div>
                {rogue(o) ? <Chip tone={TONE.bad}>Possibly rogue</Chip> : <Chip tone="ok">Offer</Chip>}
              </div>
              <dl className="kv">
                <dt>Offered IP</dt><dd className="mono"><b>{o.offered_ip}</b>{o.prefix != null ? ` /${o.prefix}` : ""}</dd>
                <dt>Gateway</dt><dd className="mono">{o.gateway || <span className="muted">none</span>}</dd>
                <dt>DNS</dt><dd className="mono">{o.dns || <span className="muted">none</span>}</dd>
                {o.domain && <><dt>Domain</dt><dd className="mono">{o.domain}</dd></>}
                <dt>Lease</dt><dd>{o.lease || "—"}{o.renew ? <span className="muted"> · renews after {o.renew}</span> : null}</dd>
                {o.ntp && <><dt>NTP</dt><dd className="mono">{o.ntp}</dd></>}
                {(o.tftp || o.bootfile) && <><dt>Boot</dt><dd className="mono">{[o.tftp, o.bootfile].filter(Boolean).join(" · ")}</dd></>}
              </dl>
              <Collapsible title="All options" badge={<span className="muted">{o.options.length}</span>} variant="inline">
                <DataGrid id="dhcp-options" rows={o.options} cols={[
                  { key: "code", label: "Code", num: true, mono: true }, { key: "name", label: "Option" },
                  { key: "value", label: "Value", mono: true, addr: false },
                ]} />
              </Collapsible>
            </section>
          ))}
        </div>
      )}
    </div>
  );
}
