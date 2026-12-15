import { AddrMenu } from "./grid";
import { Chip } from "./ui";

const flag = (cc?: string | null) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "");
const ms = (v: number | null | undefined) => (v === null || v === undefined ? "—" : `${v} ms`);

function lossChip(loss: number | null, note: string) {
  if (loss === null || loss === undefined) return <span className="muted">—</span>;
  if (loss === 0) return <Chip sm tone="ok">0%</Chip>;
  return <Chip sm tone={note.startsWith("Probably") ? "neutral" : "bad"}>{loss}%</Chip>;
}

/** Route map: the path drawn as a rail of hops, grouped by the network that owns them. */
export function RouteView({ r }: { r: any }) {
  const scale = Math.max(...r.hops.map((h: any) => h.max_ms ?? h.avg_ms ?? 0), 1);
  let lastNet = "";
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="statrow">
        <div><b>{r.hops.length}</b><small>hops</small></div>
        {r.running && !r.reached
          ? <div><b>{r.tracing ? "Tracing…" : "Measuring…"}</b><small>{r.tracing ? `looking for hop ${r.hops.length + 1}` : "pinging the hops"}</small></div>
          : <div><b>{r.reached ? ms(r.final_ms) : "Not reached"}</b><small>{r.reached ? "to the destination" : `${r.target_ip} did not answer`}</small></div>}
        <div><b>{r.networks.length}</b><small>networks crossed</small></div>
        <div><b>{r.countries.map(flag).join(" ") || "—"}</b><small>{r.countries.join(", ") || "countries"}</small></div>
      </div>
      <div className="row wrap" style={{ gap: 6 }}>
        <Chip icon="cpu">This PC</Chip>
        {r.networks.map((n: any, i: number) => (
          <span key={i} className="row" style={{ gap: 6 }}><span className="muted">→</span>
            <Chip tone={n.label === "Private network" ? "neutral" : "accent"}>{flag(n.country)} {n.label}{n.asn ? ` · AS${n.asn}` : ""}</Chip></span>
        ))}
        {r.reached && <span className="row" style={{ gap: 6 }}><span className="muted">→</span><Chip tone="ok" icon="check">{r.target}</Chip></span>}
      </div>
      <div className="tablebox"><div className="scroll">
        <table className="t route">
          <thead><tr><th style={{ width: 40 }} /><th>Hop</th><th>Address</th><th style={{ width: "26%" }}>Latency (min · avg · max)</th><th className="num">Jitter</th><th>Loss</th><th>Notes</th></tr></thead>
          <tbody>
            {r.hops.map((h: any, i: number) => {
              const net = h.ip ? (h.as_name || (h.asn ? `AS${h.asn}` : h.scope === "private" ? "Private network" : "Unknown")) : lastNet;
              const header = h.ip && net !== lastNet;
              if (h.ip) lastNet = net;
              const last = i === r.hops.length - 1 && !r.tracing;
              return [
                header && (
                  <tr key={`n${i}`} className="netrow"><td className="rail"><span className="line" /></td>
                    <td colSpan={6}><b>{flag(h.country)} {net}</b>{h.asn && <span className="muted"> · AS{h.asn}{h.prefix ? ` · ${h.prefix}` : ""}</span>}</td></tr>
                ),
                <tr key={h.hop}>
                  <td className="rail"><span className={`line ${last ? "end" : ""}`} /><span className={`node ${h.ip ? (last && r.reached ? "dest" : "") : "silent"}`} /></td>
                  <td className="mono">{h.hop}</td>
                  <td>{h.ip ? <span className="addrcell"><span className="stack"><span className="mono">{h.ip}</span>{h.name && <small>{h.name}</small>}</span><AddrMenu value={h.ip} kind="ip" /></span> : <span className="muted">* * *</span>}</td>
                  <td>{h.measuring && h.loss_pct == null ? (
                    <span className="row" style={{ gap: 8 }}><span className="mono">{h.tracert_ms != null ? `${h.tracert_ms} ms` : ""}</span><span className="muted measuring">pinging…</span></span>
                  ) : h.avg_ms !== null && h.avg_ms !== undefined ? (
                    <div className="lat"><div className="range" style={{ left: `${((h.min_ms ?? h.avg_ms) / scale) * 100}%`, width: `${Math.max(1, (((h.max_ms ?? h.avg_ms) - (h.min_ms ?? h.avg_ms)) / scale) * 100)}%` }} />
                      <div className="avg" style={{ left: `${(h.avg_ms / scale) * 100}%` }} />
                      <span className="mono">{h.min_ms ?? "—"} · <b>{h.avg_ms}</b> · {h.max_ms ?? "—"} ms</span></div>) : <span className="muted">—</span>}</td>
                  <td className="num">{ms(h.jitter_ms)}</td>
                  <td>{lossChip(h.loss_pct, h.note)}</td>
                  <td className="muted" style={{ fontSize: 12 }}>{h.note}</td>
                </tr>,
              ];
            })}
            {r.tracing && (
              <tr className="waiting"><td className="rail"><span className="line end" /><span className="node silent" /></td>
                <td className="mono muted">{(r.hops[r.hops.length - 1]?.hop ?? 0) + 1}</td>
                <td colSpan={5} className="muted measuring">Waiting for the next hop…</td></tr>
            )}
          </tbody>
        </table>
      </div></div>
      <div className="muted" style={{ fontSize: 12 }}>Each hop was pinged {r.probes} times. Loss at a middle hop that later hops do not share is the router ignoring pings to itself, not real loss.</div>
    </div>
  );
}
