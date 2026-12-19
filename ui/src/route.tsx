import { useState } from "react";
import { AddrMenu, DataGrid } from "./grid";
import { plural, Stats, Verdict } from "./results";
import { Chip } from "./ui";

const flag = (cc?: string | null) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "");
const ms = (v: number | null | undefined) => (v === null || v === undefined ? "—" : `${v} ms`);

function lossChip(loss: number | null, note: string) {
  if (loss === null || loss === undefined) return <span className="muted">—</span>;
  if (loss === 0) return <Chip sm tone="ok">0%</Chip>;
  return <Chip sm tone={note.startsWith("Probably") ? "neutral" : "bad"}>{loss}%</Chip>;
}

/** The network that owns each hop; a silent hop takes the network of the hop before it. */
function hopNets(hops: any[]): string[] {
  let last = "";
  return hops.map((h) => {
    if (h.ip) last = h.as_name || (h.asn ? `AS${h.asn}` : h.scope === "private" ? "Private network" : "Unknown");
    return last;
  });
}
/** Loss that carries on to the hops after it (real loss), not a router that ignores pings to itself. */
const realLoss = (h: any) => !!h.loss_pct && !String(h.note || "").startsWith("Probably");

/** The biggest rise in average latency from one answering hop to the next. */
function biggestJump(hops: any[]): { hop: any; by: number } | null {
  let prev: number | null = null, best: { hop: any; by: number } | null = null;
  for (const h of hops) {
    if (h.avg_ms === null || h.avg_ms === undefined) continue;
    if (prev !== null && h.avg_ms - prev > (best?.by ?? 0)) best = { hop: h, by: Math.round((h.avg_ms - prev) * 10) / 10 };
    prev = h.avg_ms;
  }
  return best;
}

/** Route map: the verdict, latency along the path, then the path drawn as a rail of hops grouped by the
 *  network that owns them. Right-click candidates for the native app: a hop's address (already wired:
 *  Host dossier, Ping, Port scan, Monitor, Copy) and a network row (Copy ASN, Look up the network). */
export function RouteView({ r }: { r: any }) {
  const scale = Math.max(...r.hops.map((h: any) => h.max_ms ?? h.avg_ms ?? 0), 1);
  let lastNet = "";
  const answered = r.hops.filter((h: any) => h.ip);
  const lastHop = answered[answered.length - 1];
  const jump = biggestJump(r.hops);
  const bigJump = jump && jump.by >= 40 && jump.by >= (r.final_ms ?? 0) * 0.4 ? jump : null;
  const nets = r.networks.map((n: any) => n.label).join(" → ");
  const destLoss = r.reached && lastHop && realLoss(lastHop) ? lastHop.loss_pct : 0;
  const lossStart = r.hops.find(realLoss);
  const jumpText = bigJump ? `Most of the delay is added at hop ${bigJump.hop.hop} (+${bigJump.by} ms${bigJump.hop.as_name ? `, entering ${bigJump.hop.as_name}` : ""}).` : "";
  const verdict = r.running && !r.reached
    ? <Verdict tone="accent" icon="route" title={`Tracing the route to ${r.target}`} sub={r.tracing ? `Looking for hop ${r.hops.length + 1}…` : "Pinging every hop to measure latency and loss…"} />
    : !r.reached
      ? <Verdict tone="bad" icon="alert" title={`${r.target} did not answer`}
          sub={lastHop ? `The trace got as far as hop ${lastHop.hop}, ${lastHop.name || lastHop.ip}${lastHop.as_name ? ` (${lastHop.as_name})` : ""}. The host or a firewall past that point may drop the probes; try TCP probes in the settings.` : "No hop answered. Check that this PC has a working network connection."} />
      : destLoss
        ? <Verdict tone="warn" icon="alert" title={`Reached ${r.target}, but ${destLoss}% of pings were lost`}
            sub={`${lossStart ? `The loss starts at hop ${lossStart.hop}${lossStart.as_name ? ` (${lossStart.as_name})` : ""} and carries on to the end.` : ""} ${jumpText}`.trim()} />
        : <Verdict tone="ok" icon="check" title={`Reached ${r.target} in ${plural(r.hops.length, "hop")}, ${ms(r.final_ms)}`}
            sub={jumpText || (nets ? `Through ${nets}.` : undefined)} />;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {verdict}
      <Stats items={[
        { label: "hops", value: r.hops.length },
        { label: r.reached ? "to the destination" : "last answer", value: r.reached ? r.final_ms ?? "—" : lastHop?.avg_ms ?? "—", unit: "ms" },
        { label: "networks crossed", value: r.networks.length },
        { label: r.countries.join(", ") || "countries", value: r.countries.map(flag).join(" ") || "—" },
        ...(bigJump ? [{ label: `biggest rise, hop ${bigJump.hop.hop}`, value: `+${bigJump.by}`, unit: "ms", tone: "warn" as const }] : []),
      ]} />
      {answered.length > 1 && <PathProfile r={r} jumpHop={bigJump?.hop.hop} />}
      <div className="row wrap" style={{ gap: 8 }}>
        <Chip icon="cpu">This PC</Chip>
        {r.networks.map((n: any, i: number) => (
          <span key={i} className="row" style={{ gap: 8 }}><span className="muted">→</span>
            <Chip tone={n.label === "Private network" ? "neutral" : "accent"}>{flag(n.country)} {n.label}{n.asn ? ` · AS${n.asn}` : ""}</Chip></span>
        ))}
        {r.reached && <span className="row" style={{ gap: 8 }}><span className="muted">→</span><Chip tone="ok" icon="check">{r.target}</Chip></span>}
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
                  <td className="muted" style={{ fontSize: "var(--fs-caption)" }}>{h.note}</td>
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
      <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{r.method && r.method !== "ICMP" ? `Hops found with ${r.method} probes. ` : ""}Each hop was pinged {r.probes} times. Loss at a middle hop that later hops do not share is the router ignoring pings to itself, not real loss.</div>
      {r.compare && !r.running && <Compare c={r.compare} />}
    </div>
  );
}

/** Average latency at each hop, on bands that show which network owns that stretch of the path. */
function PathProfile({ r, jumpHop }: { r: any; jumpHop?: number }) {
  const hops: any[] = r.hops;
  const nets = hopNets(hops);
  const W = 900, H = 120, TOP = 22, n = hops.length;
  const top = Math.max(...hops.map((h) => h.avg_ms ?? 0), 1) * 1.15;
  const x = (i: number) => (n === 1 ? W / 2 : 16 + (i / (n - 1)) * (W - 32));
  const y = (v: number) => TOP + H - (v / top) * H;
  const bands: { name: string; from: number; to: number }[] = [];
  nets.forEach((name, i) => {
    const b = bands[bands.length - 1];
    if (b && b.name === name) b.to = i; else bands.push({ name, from: i, to: i });
  });
  const half = n > 1 ? (W - 32) / (n - 1) / 2 : W / 2;
  const pts = hops.map((h, i) => (h.avg_ms !== null && h.avg_ms !== undefined ? `${x(i)},${y(h.avg_ms)}` : null)).filter(Boolean);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
      <svg className="pathprofile" viewBox={`0 0 ${W} ${TOP + H + 18}`} role="img" aria-label={`Latency at each hop to ${r.target}`}>
        {bands.map((b, i) => {
          const x0 = Math.max(0, x(b.from) - half), x1 = Math.min(W, x(b.to) + half);
          return <g key={i}>
            <rect className="band" x={x0} y={0} width={x1 - x0} height={TOP + H} fill={i % 2 ? "transparent" : "var(--surface2)"} />
            {x1 - x0 > 60 && <text x={x0 + 6} y={14}>{b.name.length > Math.floor((x1 - x0) / 7) ? `${b.name.slice(0, Math.floor((x1 - x0) / 7) - 1)}…` : b.name}</text>}
          </g>;
        })}
        {[0.5, 1].map((f) => <g key={f}><line className="grid" x1={0} x2={W} y1={y(top * f / 1.15)} y2={y(top * f / 1.15)} />
          <text x={W - 4} y={y(top * f / 1.15) - 3} textAnchor="end">{Math.round(top * f / 1.15)} ms</text></g>)}
        <polyline className="line" points={pts.join(" ")} />
        {hops.map((h, i) => {
          const has = h.avg_ms !== null && h.avg_ms !== undefined;
          const last = i === n - 1 && r.reached;
          const cls = !h.ip ? "silent" : last ? "dest" : h.hop === jumpHop ? "jump" : realLoss(h) ? "lossy" : "";
          return <circle key={h.hop} className={`node ${cls}`} cx={x(i)} cy={has ? y(h.avg_ms) : TOP + H} r={5}>
            <title>{`Hop ${h.hop}: ${h.ip ? `${h.name || h.ip}${has ? `, ${h.avg_ms} ms` : ""}${h.loss_pct ? `, ${h.loss_pct}% lost` : ""}` : "no answer"} (${nets[i]})`}</title></circle>;
        })}
        {hops.map((h, i) => (n <= 20 || i % Math.ceil(n / 20) === 0 || i === n - 1) && <text key={`l${h.hop}`} x={x(i)} y={TOP + H + 14} textAnchor="middle">{h.hop}</text>)}
      </svg>
      <div className="rlegend">
        <span><i style={{ background: "var(--accent)" }} />Average reply time at each hop</span>
        {jumpHop && <span><i style={{ background: "var(--warn)" }} />Biggest rise</span>}
        <span><i style={{ background: "transparent", outline: "1px dashed var(--border2)" }} />Hop did not answer</span>
        <span>Shaded bands are the networks the path crosses.</span>
      </div>
    </div>
  );
}

const CHANGE_TONE: Record<string, "bad" | "warn" | "ok" | "neutral"> = { "different router": "warn", added: "warn", gone: "warn", slower: "bad", "new loss": "bad", faster: "ok" };

/** This route against the previous trace to the same host. */
function Compare({ c }: { c: any }) {
  const [all, setAll] = useState(false);
  const when = new Date(c.when * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  const rows = all ? c.rows : c.rows.filter((x: any) => x.change);
  return (
    <div className="card" style={{ padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="row wrap" style={{ gap: 12 }}>
        <b>Compared with {when}</b>
        {c.path_changed ? <Chip tone="warn">The path changed</Chip> : <Chip tone="ok" icon="check">Same path</Chip>}
        <span className="muted">{c.changed ? `${c.changed} hop${c.changed === 1 ? "" : "s"} changed` : "No hop changed by much"}{c.method && c.method !== "ICMP" ? ` · earlier run used ${c.method}` : ""}</span>
        <label className="check" style={{ marginLeft: "auto" }}><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /><span>Show every hop</span></label>
      </div>
      {rows.length > 0 && <DataGrid id="route-compare" rows={rows} pageSize={100} cols={[
        { key: "hop", label: "Hop", num: true },
        { key: "before", label: "Before", mono: true, value: (x: any) => x.before || "* * *" },
        { key: "after", label: "Now", mono: true, value: (x: any) => x.after || "* * *" },
        { key: "before_ms", label: "Before", num: true, render: (x: any) => ms(x.before_ms) },
        { key: "after_ms", label: "Now", num: true, render: (x: any) => ms(x.after_ms) },
        { key: "change", label: "Change", render: (x: any) => x.change ? <Chip sm tone={CHANGE_TONE[x.change] || "neutral"}>{x.change}</Chip> : <span className="muted">—</span> },
      ]} />}
    </div>
  );
}
