import { DataGrid } from "./grid";
import { Chip } from "./ui";

const SERIES = 8;
const color = (i: number) => `var(--s${(i % SERIES) + 1})`;
const tone = (l: string) => (l === "bad" ? "bad" : l === "warn" ? "warn" : l === "ok" ? "ok" : "neutral") as any;

function Channels24({ aps }: { aps: any[] }) {
  const W = 640, H = 170, x0 = 24, x1 = W - 10;
  const x = (ch: number) => x0 + ((ch + 1) / 16) * (x1 - x0);  // channels -1..15 span the axis
  const y = (pct: number) => H - (pct / 100) * (H - 16);
  const list = aps.filter((a) => a.band === "2.4 GHz" && a.channel && a.signal !== null).slice(0, 24);
  return (
    <svg className="chart wifi" viewBox={`0 0 ${W} ${H + 18}`} role="img" aria-label="2.4 GHz channel overlap">
      {[25, 50, 75, 100].map((p) => <line key={p} className="grid" x1={x0} x2={x1} y1={y(p)} y2={y(p)} />)}
      {list.map((a, i) => {
        const c = a.channel, top = y(a.signal);
        const d = `M ${x(c - 2)} ${H} C ${x(c - 1.5)} ${top}, ${x(c - 0.8)} ${top}, ${x(c)} ${top} S ${x(c + 1.5)} ${top}, ${x(c + 2)} ${H}`;
        return <g key={a.bssid}><path d={d} style={{ stroke: a.mine ? "var(--accent)" : color(i), fill: a.mine ? "var(--accent)" : color(i) }} className={a.mine ? "mine" : ""} />
          <text x={x(c)} y={top - 4} textAnchor="middle">{a.ssid || "hidden"}</text><title>{`${a.ssid || "Hidden"} · ch ${c} · ${a.signal}%`}</title></g>;
      })}
      <line className="axis" x1={x0} x2={x1} y1={H} y2={H} />
      {Array.from({ length: 13 }, (_, i) => i + 1).map((c) => <text key={c} x={x(c)} y={H + 13} textAnchor="middle" className={[1, 6, 11].includes(c) ? "strong" : ""}>{c}</text>)}
    </svg>
  );
}

function Channels5({ aps, band }: { aps: any[]; band: string }) {
  const list = aps.filter((a) => a.band === band && a.channel && a.signal !== null);
  const chans = [...new Set(list.map((a) => a.channel))].sort((a, b) => a - b);
  if (!chans.length) return null;
  const W = 640, H = 150, x0 = 24, x1 = W - 10, step = (x1 - x0) / (chans.length + 1);
  const y = (pct: number) => H - (pct / 100) * (H - 16);
  return (
    <svg className="chart wifi" viewBox={`0 0 ${W} ${H + 18}`} role="img" aria-label={`${band} channels`}>
      {[25, 50, 75, 100].map((p) => <line key={p} className="grid" x1={x0} x2={x1} y1={y(p)} y2={y(p)} />)}
      {list.map((a, i) => {
        const cx = x0 + (chans.indexOf(a.channel) + 1) * step, w = Math.min(step * 0.42, 40), top = y(a.signal);
        return <g key={a.bssid}><path d={`M ${cx - w} ${H} L ${cx - w * 0.6} ${top} L ${cx + w * 0.6} ${top} L ${cx + w} ${H}`}
          style={{ stroke: a.mine ? "var(--accent)" : color(i), fill: a.mine ? "var(--accent)" : color(i) }} className={a.mine ? "mine" : ""} />
          <title>{`${a.ssid || "Hidden"} · ch ${a.channel} · ${a.signal}%`}</title></g>;
      })}
      <line className="axis" x1={x0} x2={x1} y1={H} y2={H} />
      {chans.map((c, i) => <text key={c} x={x0 + (i + 1) * step} y={H + 13} textAnchor="middle">{c}</text>)}
    </svg>
  );
}

function SignalOverTime({ aps, duration }: { aps: any[]; duration: number }) {
  const top = aps.filter((a) => a.history.length > 1).slice(0, SERIES);
  if (!top.length) return <div className="muted">Signal history appears after a few scans.</div>;
  const W = 640, H = 160, x0 = 30, x1 = W - 8, T = Math.max(duration, ...top.flatMap((a) => a.history.map((h: any) => h[0])), 1);
  const x = (t: number) => x0 + (t / T) * (x1 - x0), y = (p: number) => H - (p / 100) * (H - 8);
  return (
    <div>
      <svg className="chart wifi" viewBox={`0 0 ${W} ${H + 18}`} role="img" aria-label="Signal over time">
        {[25, 50, 75, 100].map((p) => <g key={p}><line className="grid" x1={x0} x2={x1} y1={y(p)} y2={y(p)} /><text x={2} y={y(p) + 3}>{p}%</text></g>)}
        {top.map((a, i) => <polyline key={a.bssid} className="sig" style={{ stroke: a.mine ? "var(--accent)" : color(i) }}
          points={a.history.filter((h: any) => h[1] !== null).map((h: any) => `${x(h[0])},${y(h[1])}`).join(" ")} />)}
        <line className="axis" x1={x0} x2={x1} y1={H} y2={H} />
        <text x={x0} y={H + 13}>0 s</text><text x={x1} y={H + 13} textAnchor="end">{Math.round(T)} s</text>
      </svg>
      <div className="row wrap" style={{ gap: 12, fontSize: 12 }}>
        {top.map((a, i) => <span key={a.bssid} className="row" style={{ gap: 6 }}><span className="key" style={{ background: a.mine ? "var(--accent)" : color(i) }} />{a.ssid || "Hidden"} <span className="muted mono">{a.bssid.slice(-5)}</span></span>)}
      </div>
    </div>
  );
}

export function WifiView({ r }: { r: any }) {
  const me = r.connected.find((c: any) => (c.state || "").toLowerCase() === "connected");
  const flagged = r.aps.filter((a: any) => a.flags.some((f: any) => f.level === "bad" || f.level === "warn"));
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="statrow">
        <div><b>{r.aps.length}</b><small>access points · {r.samples} scans over {r.duration} s</small></div>
        <div><b>{flagged.length}</b><small>flagged for security</small></div>
        {me && <div><b>{me.ssid}</b><small>you: ch {me.channel} · {me.signal} · {me.rx_mbps ? `${me.rx_mbps} Mbps` : me.radio}</small></div>}
        {Object.entries(r.recommend).map(([b, c]: any) => <div key={b}><b>Channel {c}</b><small>quietest on {b}</small></div>)}
      </div>
      {r.live && <div className="muted" style={{ fontSize: 12 }}>Still watching. These charts update every few scans.</div>}
      <div className="grid g2" style={{ gap: 16 }}>
        {r.channels["2.4 GHz"] && <div><div className="label">2.4 GHz channels (1, 6 and 11 do not overlap)</div><Channels24 aps={r.aps} /></div>}
        {r.channels["5 GHz"] && <div><div className="label">5 GHz channels</div><Channels5 aps={r.aps} band="5 GHz" /></div>}
        {r.channels["6 GHz"] && <div><div className="label">6 GHz channels</div><Channels5 aps={r.aps} band="6 GHz" /></div>}
        <div><div className="label">Signal over time (strongest {Math.min(SERIES, r.aps.length)})</div><SignalOverTime aps={r.aps} duration={r.duration} /></div>
      </div>
      <DataGrid id="wifi-aps" rows={r.aps} title="Access points" search maxHeight={560} rowKey={(a: any) => a.bssid} rowClass={(a: any) => (a.mine ? "sel" : "")} cols={[
        { key: "ssid", label: "Network", value: (a: any) => a.ssid || "Hidden", render: (a: any) => <span className="stack"><b style={{ fontWeight: 600 }}>{a.ssid || <i className="muted">Hidden</i>} {a.mine && <Chip sm tone="accent">connected</Chip>}</b><small>{a.vendor || ""}{a.stations !== undefined ? ` · ${a.stations} clients` : ""}</small></span> },
        { key: "bssid", label: "BSSID", addr: "mac" },
        { key: "channel", label: "Band · Ch", value: (a: any) => a.channel ?? "", render: (a: any) => <span className="nowrap">{a.band} · {a.channel ?? "—"}</span> },
        { key: "signal", label: "Signal", num: true, render: (a: any) => `${a.signal ?? "—"}%` },
        { key: "range", label: "Range", num: true, value: (a: any) => a.signal_max, render: (a: any) => <span className="muted">{a.signal_min}–{a.signal_max}%</span> },
        { key: "auth", label: "Security", render: (a: any) => <span className="nowrap">{a.auth}<small className="muted"> · {a.encryption}</small></span> },
        { key: "flags", label: "Flags", value: (a: any) => a.flags.map((f: any) => f.short).join(" "), render: (a: any) => <span className="row wrap" style={{ gap: 4 }}>{a.flags.filter((f: any) => f.level !== "info" || !a.ssid || f.text.startsWith("Hidden")).map((f: any, i: number) =>
          <span key={i} title={f.text}><Chip sm tone={tone(f.level)}>{f.short}</Chip></span>)}</span> },
      ]} />
    </div>
  );
}
