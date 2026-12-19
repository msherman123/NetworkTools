import type React from "react";
import { useApp } from "./App";
import { AddrMenu, addrMenu, DataGrid } from "./grid";
import { ctxMenu, openMenu } from "./menu";
import { latencyWord, ms, plural, Stats, Verdict } from "./results";
import { Btn, Chip, Collapsible } from "./ui";

type Sample = [number, number | null, (number | null)?];
const fmtDur = (sec: number) => (sec < 120 ? `${Math.round(sec)} s` : sec < 7200 ? `${Math.round(sec / 60)} min` : `${(sec / 3600).toFixed(1)} h`);
const isIp = (s?: string | null) => !!s && (/^[\d.]+$/.test(s) || s.includes(":"));

/** A single-host ping: the verdict, the figures, a reply chart and every reply in a fold.
 *  Right-click candidates for the native app: the host (Host dossier, Traceroute, Port scan, Monitor, Copy),
 *  and a reply row (Copy). */
export function PingView({ d, running }: { d: any; running: boolean }) {
  const { runTool } = useApp();
  const s: Sample[] = d.samples || [];
  if (!s.length) return running ? <Verdict tone="accent" icon="pulse" title={`Pinging ${d.host}…`} sub="Waiting for the first reply." /> : null;
  const target = d.ip && d.ip !== d.host ? <>{d.host} <span className="muted mono">({d.ip})</span></> : d.host;
  const host = target;
  // the whole title is an address cell: right-click it for the address menu; the ⋯ button sits at its end
  const T = (t: React.ReactNode) => <span className="addrcell"><span>{t}</span><AddrMenu value={d.ip || d.host} /></span>;
  const lat = latencyWord(d.avg);
  const osHint = d.ttl ? `TTL ${d.ttl}${d.os ? `, likely ${d.os}` : ""}` : "";
  const facts = [`${d.received} of ${d.sent} replies`, d.avg !== null && `average ${ms(d.avg)}${lat.word ? ` (${lat.word})` : ""}`, osHint].filter(Boolean).join(" · ");
  const verdict = running
    ? <Verdict tone="accent" icon="pulse" title={T(<>Pinging {host}</>)} sub={facts} />
    : d.received === 0
      ? <Verdict tone="bad" icon="alert" title={T(<>{host} did not answer</>)}
          sub="It may be switched off, not on this network, or blocking ping (Windows Firewall blocks it by default). A trace shows where the path stops; a port scan can find a host that ignores ping.">
          <Btn sm icon="route" onClick={() => runTool("traceroute", { host: d.ip || d.host })}>Traceroute</Btn>
          {isIp(d.ip || d.host) && <Btn sm icon="scan" onClick={() => runTool("port_scan", { target: d.ip || d.host })}>Port scan</Btn>}
        </Verdict>
      : d.loss > 0
        ? <Verdict tone="warn" icon="alert" title={T(<>{host} answers, but {d.loss}% of pings were lost</>)} sub={facts}>
            <Btn sm icon="route" onClick={() => runTool("traceroute", { host: d.ip || d.host })} title="Find the hop where the loss starts">Find where</Btn>
          </Verdict>
        : <Verdict tone={lat.tone === "warn" ? "warn" : "ok"} icon={lat.tone === "warn" ? "alert" : "check"} title={T(<>{host} is up{d.avg !== null ? `, ${ms(d.avg)} on average` : ""}</>)} sub={facts} />;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-4)" }}>
      {verdict}
      {d.received > 0 && <Stats items={[
        { label: "lost", value: `${d.loss}%`, tone: d.loss > 0 ? "warn" : undefined },
        { label: "average", value: d.avg ?? "—", unit: d.avg !== null ? "ms" : undefined },
        { label: "fastest · slowest", value: <>{d.min ?? "—"} · {d.max ?? "—"}</>, unit: "ms" },
        { label: "jitter", value: d.jitter ?? "—", unit: d.jitter !== null ? "ms" : undefined, title: "Average change between one reply time and the next. Over 30 ms hurts calls and games." },
      ]} />}
      {d.received > 0 && <PingChart s={s} avg={d.avg} running={running} host={d.host} />}
      <Collapsible variant="inline" title="Every reply" hint={plural(s.length, "ping")} storeKey="ping-replies">
        <DataGrid id="ping-replies" pageSize={100} noun={["reply", "replies"]} rows={s.map((x, i) => ({ n: i + 1, t: x[0], ms: x[1], ttl: x[2] ?? null }))}
          rowMenu={(r: any) => ({ label: `Ping ${r.n}`, items: [{ icon: "copy", label: "Copy", onClick: () => navigator.clipboard.writeText(`${r.n}\t${r.t} s\t${r.ms ?? "no reply"}\t${r.ttl ?? ""}`) }] })}
          cols={[
            { key: "n", label: "#", num: true },
            { key: "t", label: "Sent at", num: true, render: (r: any) => `${r.t} s` },
            { key: "ms", label: "Reply time", num: true, value: (r: any) => r.ms ?? "", render: (r: any) => r.ms === null ? <span className="muted">—</span> : ms(r.ms) },
            { key: "ttl", label: "TTL", num: true, value: (r: any) => r.ttl ?? "" },
            { key: "ok", label: "Result", value: (r: any) => (r.ms === null ? "No reply" : "Reply"), render: (r: any) => r.ms === null ? <Chip sm tone="bad">No reply</Chip> : <Chip sm tone="ok">Reply</Chip> },
          ]} />
      </Collapsible>
    </div>
  );
}

/** Few pings: one bar each, so every reply can be read. Many pings (keep pinging): a line over time. */
function PingChart({ s, avg, running, host }: { s: Sample[]; avg: number | null; running: boolean; host: string }) {
  const W = 900, H = 150, n = s.length;
  const got = s.map((p) => p[1]).filter((v): v is number => v !== null);
  const top = Math.max(...got, 1) * 1.15;
  const y = (v: number) => H - (v / top) * (H - 10);
  const bars = n <= 60;
  const slot = W / n;
  const x = (i: number) => (bars ? i * slot + slot / 2 : (i / Math.max(1, n - 1)) * W);
  const segs: string[][] = [];
  let cur: string[] | null = null;
  if (!bars) s.forEach(([, v], i) => {
    if (v === null) { cur = null; return; }
    if (!cur) { cur = []; segs.push(cur); }
    cur.push(`${x(i)},${y(v)}`);
  });
  const ticks = [0.25, 0.5, 0.75, 1].map((f) => top * f);
  const tick = (v: number) => (top < 10 ? v.toFixed(1) : String(Math.round(v)));
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-2)" }}>
      <svg className="pingchart" viewBox={`0 0 ${W} ${H + 18}`} preserveAspectRatio="none" role="img" aria-label={`Reply times from ${host}`}>
        {ticks.map((v) => <g key={v}><line className="grid" x1={0} x2={W} y1={y(v)} y2={y(v)} /><text x={2} y={y(v) - 3}>{tick(v)} ms</text></g>)}
        {s.map(([t, v], i) => v === null
          ? <rect key={i} className="lost" x={bars ? i * slot + slot * 0.15 : x(i) - Math.max(1, slot / 2)} y={0} width={bars ? slot * 0.7 : Math.max(2, slot)} height={H}><title>{`Ping ${i + 1} at ${t} s: no reply`}</title></rect>
          : bars ? <rect key={i} className="pbar" x={i * slot + slot * 0.15} y={y(v)} width={slot * 0.7} height={Math.max(1, H - y(v))} rx={2}><title>{`Ping ${i + 1}: ${ms(v)}`}</title></rect> : null)}
        {!bars && segs.map((p, i) => p.length === 1
          ? <circle key={i} className="dot" cx={p[0].split(",")[0]} cy={p[0].split(",")[1]} r={2} />
          : <polyline key={i} className="line" points={p.join(" ")} />)}
        {avg !== null && got.length > 1 && <line className="avgline" x1={0} x2={W} y1={y(avg)} y2={y(avg)}><title>{`Average ${ms(avg)}`}</title></line>}
        <line className="axis" x1={0} x2={W} y1={H} y2={H} />
        {bars ? <><text x={x(0)} y={H + 14} textAnchor="middle">1</text>{n > 1 && <text x={x(n - 1)} y={H + 14} textAnchor="middle">{n}</text>}</>
          : <><text x={0} y={H + 14}>0 s</text><text x={W} y={H + 14} textAnchor="end">{running ? "now" : fmtDur(s[n - 1][0])}</text></>}
      </svg>
      <div className="rlegend">
        <span><i style={{ background: "var(--accent)" }} />Reply time</span>
        {avg !== null && got.length > 1 && <span><i style={{ background: "var(--ok)", height: 2 }} />Average</span>}
        <span><i style={{ background: "var(--bad)", opacity: .55 }} />No reply</span>
        {running && <span>Press Stop to finish and keep the results.</span>}
      </div>
    </div>
  );
}

const ipToInt = (ip: string) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);
const intToIp = (n: number) => [24, 16, 8, 0].map((b) => (n >>> b) & 255).join(".");

/** A sweep: the verdict, then one cell per address, coloured when it answered. Click or right-click a cell
 *  for the address menu (the same as a native right-click menu would offer). */
export function SweepView({ d }: { d: any }) {
  const app = useApp();
  const alive: Record<string, any> = d.alive || {};
  const up = Object.keys(alive).length;
  const start = ipToInt(d.first);
  const cols = d.total <= 256 ? 16 : d.total <= 1024 ? 32 : 64;
  const times = Object.values(alive).map((a: any) => a.ms).filter((v: any) => v !== null && v !== undefined) as number[];
  const os = new Map<string, number>();
  Object.values(alive).forEach((a: any) => { if (a.os) os.set(a.os, (os.get(a.os) || 0) + 1); });
  const menu = (ip: string) => addrMenu(ip, "ip", app);
  const verdict = d.running
    ? <Verdict tone="accent" icon="pulse" title={`Sweeping ${d.label}`} sub={`${d.done.toLocaleString()} of ${d.total.toLocaleString()} checked · ${plural(up, "address", "addresses")} answered so far`} />
    : up
      ? <Verdict tone="ok" icon="check" title={`${plural(up, "address", "addresses")} of ${d.total.toLocaleString()} answered in ${d.label}`}
          sub="Devices that block ping (many phones, Windows PCs with the firewall on) do not show here.">
          <Btn sm icon="discover" onClick={() => app.runTool("lan_discovery", { network: d.label })} title="ARP discovery finds devices that ignore ping (same network only)">Find more with LAN discovery</Btn>
        </Verdict>
      : <Verdict tone="warn" icon="alert" title={`No address in ${d.label} answered`}
          sub="The hosts may block ping, or the range is not reachable from this PC. LAN discovery uses ARP, which devices on your own network cannot ignore.">
          <Btn sm icon="discover" onClick={() => app.runTool("lan_discovery", { network: d.label })}>LAN discovery</Btn>
        </Verdict>;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-4)" }}>
      {verdict}
      {up > 0 && <Stats items={[
        { label: "answered", value: `${Math.round((up / d.total) * 1000) / 10}%` },
        { label: "fastest · slowest", value: times.length ? <>{Math.min(...times)} · {Math.max(...times)}</> : "—", unit: times.length ? "ms" : undefined },
        ...[...os.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: `likely ${k}`, value: v, title: "Guessed from the reply TTL" })),
      ]} />}
      <div className={`sweepgrid ${d.total > 256 ? "big" : ""}`} style={{ ["--cols" as any]: cols }} role="group" aria-label={`Addresses in ${d.label}`}>
        {Array.from({ length: d.total }, (_, i) => {
          const ip = intToIp(start + i);
          const a = alive[ip];
          const last = ip.split(".")[3];
          if (!a) return <button key={ip} type="button" tabIndex={-1} title={`${ip}: ${d.running ? "no reply yet" : "no reply"}`} aria-label={`${ip} no reply`}>{last}</button>;
          const tip = [ip, a.name, a.ms !== null && a.ms !== undefined ? ms(a.ms) : null, a.ttl ? `TTL ${a.ttl}` : null, a.os].filter(Boolean).join(" · ");
          return <button key={ip} type="button" className={`up ${a.ms > 150 ? "slow" : ""}`} title={tip} aria-label={tip} aria-haspopup="menu"
            onClick={(e) => { const m = menu(ip); if (m) openMenu(m, e.currentTarget, e.currentTarget); }} {...ctxMenu(() => menu(ip))}>{last}</button>;
        })}
      </div>
      <div className="rlegend">
        <span><i style={{ background: "var(--ok)" }} />Answered</span>
        <span><i style={{ background: "var(--warn)" }} />Answered, over 150 ms</span>
        <span><i style={{ background: "var(--surface2)", outline: "1px solid var(--border)" }} />No reply</span>
        <span>Click an address for Ping, Port scan, Host dossier and more.</span>
      </div>
    </div>
  );
}
