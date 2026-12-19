import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ago, api, del, Device, onEvent, patch, post } from "../api";
import { useApp } from "../App";
import { AddrMenu, DataGrid } from "../grid";
import { Icon } from "../icons";
import { Btn, Chip, Empty, PageHead, Tabs, TimeRange, Tone, useTimeRange } from "../ui";
import { NetworkWatch } from "./Watch";
import { ConfirmDialog } from "../manage";
import { Rechecks } from "./Investigate";

interface Target { id: number; name: string; host: string; kind: "ping" | "tcp" | "http" | "cert"; port: number | null; note?: string; interval_s: number; fail_after: number;
  enabled: boolean; status: string; since: number | null; last_check: number | null; last_latency: number | null; uptime_24h: number | null;
  loss_1h: number | null; avg_1h: number | null; spark: number[] }
export interface Alert { id: number; ts: number; source: string; level: string; title: string; detail: string; seen: boolean; data: any }

const STATUS: Record<string, [string, Tone]> = { up: ["Up", "ok"], down: ["Down", "bad"], pending: ["Checking…", "neutral"], paused: ["Paused", "neutral"] };

function dur(s: number): string {
  if (s < 60) return "< 1 min";
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 172800) return `${(s / 3600).toFixed(1)} h`;
  return `${Math.floor(s / 86400)} days`;
}

const checkLabel = (t: Target) => (t.kind === "tcp" ? `TCP ${t.port}` : t.kind === "http" ? "Web page" : t.kind === "cert" ? `Certificate ${t.port || 443}` : "Ping");

function Spark({ values }: { values: number[] }) {
  if (values.length < 2) return <span className="muted">—</span>;
  const W = 120, H = 26, max = Math.max(...values, 1);
  const pts = values.map((v, i) => [(i / (values.length - 1)) * W, v < 0 ? H : H - (v / max) * (H - 3) - 1] as const);
  return (
    <svg width={W} height={H} className="spark" aria-hidden="true">
      <polyline points={pts.map((p) => p.join(",")).join(" ")} />
      {values.map((v, i) => v < 0 ? <rect key={i} x={pts[i][0] - 1.5} y={0} width={3} height={H} className="fail" /> : null)}
    </svg>
  );
}

function History({ target }: { target: Target }) {
  const [range] = useTimeRange();
  const [h, setH] = useState<any>(null);
  const load = useCallback(() => { api(`/api/monitor/${target.id}/history?seconds=${range}`).then(setH).catch(() => {}); }, [target.id, range]);
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, [load]);
  if (!h) return <div className="skeleton-list"><span className="skel" style={{ height: 180 }} /></div>;
  if ((h.points as any[]).filter((p) => p.avg !== null).length < 2)
    return <Empty icon="pulse" title="Collecting data">The chart appears after the second check, every {target.interval_s} seconds. {h.checks ? `${h.checks} check${h.checks === 1 ? "" : "s"} so far.` : ""}</Empty>;
  const W = 900, H = 180, pts = h.points as any[];
  const max = Math.max(...pts.map((p) => p.max ?? p.avg ?? 0), 1);
  const x = (i: number) => (i / Math.max(1, pts.length - 1)) * W;
  const y = (v: number) => H - (v / max) * (H - 10);
  const line = pts.map((p, i) => (p.avg !== null ? `${x(i)},${y(p.avg)}` : null));
  const segs: string[][] = [];
  line.forEach((p) => { if (p) { if (!segs.length || segs[segs.length - 1] === null as any) segs.push([]); segs[segs.length - 1].push(p); } else segs.push(null as any); });
  const fmt = (t: number) => new Date(t * 1000).toLocaleString([], Number(range) > 86400 ? { weekday: "short", hour: "numeric" } : { hour: "numeric", minute: "2-digit" });
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="row wrap">
        <span className="muted">{h.checks.toLocaleString()} checks · uptime {h.uptime ?? "—"}% · avg {h.avg ?? "—"} ms · max {h.max ?? "—"} ms</span>
      </div>
      <svg className="hist" viewBox={`0 0 ${W} ${H + 18}`} preserveAspectRatio="none" role="img" aria-label={`Latency history for ${target.host}`}>
        {[0.25, 0.5, 0.75, 1].map((f) => <g key={f}><line className="grid" x1={0} x2={W} y1={y(max * f)} y2={y(max * f)} /><text x={2} y={y(max * f) - 3}>{max < 10 ? (max * f).toFixed(1) : Math.round(max * f)} ms</text></g>)}
        {pts.map((p, i) => p.loss ? <rect key={i} className="loss" x={x(i) - W / pts.length / 2} y={0} width={W / pts.length + 0.5} height={H} opacity={0.15 + 0.6 * (p.loss / 100)}><title>{`${fmt(p.t)}: ${p.loss}% failed`}</title></rect> : null)}
        {pts.map((p, i) => p.min !== null && p.max !== null ? <line key={`r${i}`} className="band" x1={x(i)} x2={x(i)} y1={y(p.max)} y2={y(p.min)} /> : null)}
        {segs.filter(Boolean).map((s, i) => <polyline key={i} className="avg" points={s.join(" ")} />)}
        <line className="axis" x1={0} x2={W} y1={H} y2={H} />
        <text x={0} y={H + 14}>{fmt(h.start)}</text><text x={W} y={H + 14} textAnchor="end">now</text>
      </svg>
      <div className="row muted" style={{ gap: 16, fontSize: "var(--fs-caption)" }}>
        <span className="row" style={{ gap: 8 }}><span className="key avg" />Average latency</span>
        <span className="row" style={{ gap: 8 }}><span className="key band" />Min to max</span>
        <span className="row" style={{ gap: 8 }}><span className="key loss" />Failed checks</span>
      </div>
    </div>
  );
}

function AddForm({ onAdded }: { onAdded: () => void }) {
  const { toast } = useApp();
  const [f, setF] = useState({ name: "", host: "", kind: "ping", port: "", interval_s: "30", fail_after: "3" });
  const [devices, setDevices] = useState<Device[]>([]);
  useEffect(() => { api<Device[]>("/api/devices").then(setDevices).catch(() => {}); }, []);
  const set = (k: string, v: string) => setF((s) => ({ ...s, [k]: v }));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await post("/api/monitor", { name: f.name, host: f.host.trim(), kind: f.kind,
        port: f.kind === "tcp" || (f.kind === "cert" && f.port) ? Number(f.port) : null,
        interval_s: Number(f.interval_s), fail_after: Number(f.fail_after) });
      setF((s) => ({ ...s, name: "", host: "", port: "" }));
      onAdded();
    } catch (err: any) { toast(err.message, "bad"); }
  };
  const pick = (host: string) => {
    const d = devices.find((x) => x.ip === host);
    if (d && !f.name) set("name", d.name || d.hostname || "");
  };
  return (
    <form className="formgrid" onSubmit={submit} style={{ alignItems: "end" }}>
      <label className="field span2"><span>{f.kind === "http" ? "Web address" : "Device"}</span>
        <input className="input" list="mon-devices" required placeholder={f.kind === "http" ? "https://192.168.1.10:8443/health" : "IP address or host name"} value={f.host}
          onChange={(e) => { set("host", e.target.value); pick(e.target.value); }} />
        <datalist id="mon-devices">{devices.filter((d) => d.ip).map((d) => <option key={d.id} value={d.ip!}>{d.name || d.hostname || d.vendor || ""}</option>)}</datalist>
      </label>
      <label className="field"><span>Name <span className="opt">(optional)</span></span><input className="input" value={f.name} onChange={(e) => set("name", e.target.value)} placeholder="NAS" /></label>
      <label className="field"><span>Check</span>
        <select className="input" value={f.kind} onChange={(e) => set("kind", e.target.value)}>
          <option value="ping">Ping</option><option value="tcp">TCP port</option><option value="http">Web page</option>
          <option value="cert">Certificate expiry</option></select></label>
      {(f.kind === "tcp" || f.kind === "cert") && <label className="field"><span>Port</span><input className="input" type="number" min={1} max={65535} required={f.kind === "tcp"} value={f.port} onChange={(e) => set("port", e.target.value)} placeholder="443" /></label>}
      <label className="field"><span>Every (seconds)</span><input className="input" type="number" min={5} max={3600} value={f.interval_s} onChange={(e) => set("interval_s", e.target.value)} /></label>
      <label className="field"><span>Alert after failures</span><input className="input" type="number" min={1} max={20} value={f.fail_after} onChange={(e) => set("fail_after", e.target.value)} /></label>
      <Btn type="submit" kind="primary" icon="plus">Add</Btn>
    </form>
  );
}

/** One line about recent alerts, linking to the Alerts tab (instead of a second alerts list beside the page). */
export function AlertStrip({ source }: { source?: string }) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const load = useCallback(() => { api(`/api/alerts${source ? `?source=${source}` : ""}`).then((r) => setAlerts(r.alerts)).catch(() => {}); }, [source]);
  useEffect(() => { load(); return onEvent((m) => { if (m.type === "alert" || m.type === "alerts_changed") load(); }); }, [load]);
  if (!alerts.length) return null;
  const a = alerts[0];
  return (
    <a className={`alertstrip ${a.level === "bad" ? "bad" : a.level === "ok" ? "ok" : "warn"}`} href="#/monitor/alerts">
      <Icon name={a.level === "ok" ? "check" : "alert"} size={16} />
      <span className="grow ellipsis"><b>{a.title}</b> <span className="muted">{ago(a.ts)}</span></span>
      <span className="nowrap">{alerts.length === 1 ? "1 alert" : `${alerts.length} alerts`}<Icon name="chev" size={16} /></span>
    </a>
  );
}

export function AlertList({ source, compact }: { source?: string; compact?: boolean }) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const load = useCallback(() => { api(`/api/alerts${source ? `?source=${source}` : ""}`).then((r) => setAlerts(r.alerts)).catch(() => {}); }, [source]);
  useEffect(() => { load(); post("/api/alerts/seen", {}).catch(() => {}); return onEvent((m) => { if (m.type === "alert" || m.type === "alerts_changed") load(); }); }, [load]);
  const clear = async () => { await del(`/api/alerts${source ? `?source=${source}` : ""}`).catch(() => {}); load(); };
  const canNotify = typeof Notification !== "undefined";
  const [perm, setPerm] = useState(canNotify ? Notification.permission : "denied");
  return (
    <section className="card">
      <div className="card-head"><h2>Alerts</h2>
        <span className="row" style={{ gap: 8 }}>
          {canNotify && perm !== "granted" && <Btn sm icon="bell" onClick={() => Notification.requestPermission().then(setPerm)}>Desktop notifications</Btn>}
          {canNotify && perm === "granted" && <Chip sm tone="ok" icon="bell">Desktop notifications on</Chip>}
          {alerts.length > 0 && <Btn sm icon="trash" onClick={clear}>Clear</Btn>}
        </span></div>
      {alerts.length === 0 && <div className="muted">No alerts yet. You'll get one when something goes down, comes back, or a new device or DHCP server appears.</div>}
      {compact && alerts.length > 8 && <div style={{ marginBottom: 8 }}><a href="#/monitor/alerts">See all {alerts.length} alerts</a></div>}
      {alerts.slice(0, compact ? 8 : 300).map((a) => (
        <div key={a.id} className="list-row">
          <span className={`tile ${a.level === "bad" ? "bad" : a.level === "ok" ? "ok" : "warn"}`} style={{ width: 30, height: 30, borderRadius: 8 }}>
            <Icon name={a.level === "ok" ? "check" : "alert"} size={16} /></span>
          <span className="grow"><b style={{ fontWeight: 600 }}>{a.title}</b>{!a.seen && <> <Chip sm tone="accent">new</Chip></>}<br /><small className="muted">{a.detail}</small></span>
          <span className="muted nowrap" title={new Date(a.ts * 1000).toLocaleString()}>{ago(a.ts)}</span>
        </div>
      ))}
    </section>
  );
}

export default function Monitor({ arg }: { arg?: string }) {
  const tab = arg === "watch" || arg === "alerts" || arg === "rechecks" ? arg : "devices";
  const { toast, go } = useApp();
  const [targets, setTargets] = useState<Target[] | null>(null);
  const [sel, setSel] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Target | null>(null);
  const pending = useRef<number | null>(null);
  const load = useCallback(() => { api<Target[]>("/api/monitor").then(setTargets).catch(() => setTargets([])); }, []);
  useEffect(() => {
    load();
    const t = setInterval(load, 10000);
    const off = onEvent((m) => {
      if (m.type === "monitor" && pending.current === null) pending.current = window.setTimeout(() => { pending.current = null; load(); }, 800);
    });
    return () => { clearInterval(t); off(); };
  }, [load]);
  const selected = useMemo(() => targets?.find((t) => t.id === sel) || targets?.[0] || null, [targets, sel]);
  const up = targets?.filter((t) => t.status === "up").length ?? 0;
  const down = targets?.filter((t) => t.status === "down").length ?? 0;

  return (
    <div className="page">
      <PageHead title="Monitor" sub="Checks the devices you choose and watches for new devices and rogue DHCP servers while NetworkTools is open."
        tabs={<Tabs label="Monitor" reorderKey="monitor" value={tab} items={[{ id: "devices", label: "Device checks", icon: "pulse", href: "#/monitor" },
          { id: "watch", label: "Network watch", icon: "broadcast", href: "#/monitor/watch" },
          { id: "rechecks", label: "Re-checks", icon: "refresh", href: "#/monitor/rechecks" }, { id: "alerts", label: "Alerts", icon: "bell", href: "#/monitor/alerts" }]} />}>
        {tab === "devices" && <TimeRange />}
      </PageHead>
      {tab === "alerts" ? <AlertList /> : tab === "watch" ? <NetworkWatch /> : tab === "rechecks" ? (
        <Rechecks toast={toast} onOpen={(t) => go(`investigate/${encodeURIComponent(t)}`)}
          empty={<Empty icon="refresh" title="No scheduled re-checks">Open a host dossier and choose More, Watch for changes. The dossier is built again on that schedule while NetworkTools is open, and anything that changed shows under Alerts.</Empty>} />
      ) : (
        <div className="stackcol">
            <AlertStrip />
            <section className="card">
              <div className="card-head"><h2>Devices <span className="muted" style={{ fontWeight: 400 }}>{targets ? `${up} up · ${down} down` : ""}</span></h2>
                <Btn sm kind={adding ? "secondary" : "primary"} icon={adding ? "x" : "plus"} onClick={() => setAdding(!adding)}>{adding ? "Close" : "Add device"}</Btn></div>
              {adding && <div style={{ marginBottom: 16 }}><AddForm onAdded={() => { load(); }} /></div>}
              {targets && targets.length === 0 && !adding && (
                <Empty icon="pulse" title="Nothing monitored yet">Add a device to ping it or check a port on a schedule, see its history and get an alert when it drops.
                  <div className="row" style={{ justifyContent: "center", marginTop: 16 }}><Btn icon="plus" onClick={() => setAdding(true)}>Add device</Btn></div></Empty>
              )}
              {targets && targets.length > 0 && (
                <DataGrid<Target> id="monitor-targets" rows={targets} rowKey={(t) => t.id} selected={(t) => selected?.id === t.id} onRowClick={(t) => setSel(t.id)}
                  rowMenu={(t) => ({ label: `Actions for ${t.name || t.host}`, head: t.name || t.host, width: 230, items: [
                    { icon: "history", label: "Show history", onClick: () => setSel(t.id) },
                    { icon: "refresh", label: "Check now", onClick: () => post(`/api/monitor/${t.id}/check`, {}).then(() => setTimeout(load, 1500)) },
                    { icon: t.enabled ? "stop" : "play", label: t.enabled ? "Pause" : "Resume", onClick: () => patch(`/api/monitor/${t.id}`, { enabled: !t.enabled }).then(load) },
                    "-",
                    t.kind !== "http" && { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(t.host)}`) },
                    t.kind !== "http" && { icon: "connect", label: "Connect", onClick: () => go(`connect/${encodeURIComponent(t.host)}`) },
                    { icon: "copy", label: "Copy address", onClick: () => { navigator.clipboard.writeText(t.host); toast("Copied"); } },
                    "-",
                    { icon: "trash", label: "Remove…", danger: true, onClick: () => setRemoving(t) },
                  ] })} cols={[
                  { key: "status", label: "Status", value: (t) => (STATUS[t.status] || ["—"])[0], render: (t) => { const [label, tone] = STATUS[t.status] || ["—", "neutral"];
                    return <span className="nowrap"><Chip sm tone={tone}>{label}</Chip>{t.since && t.status !== "paused" && t.status !== "pending" ? <small className="muted"> {dur(Date.now() / 1000 - t.since)}</small> : null}</span>; } },
                  { key: "host", label: "Device", value: (t) => t.name || t.host, addr: false, render: (t) => <span className="addrcell"><span className="stack"><b style={{ fontWeight: 600 }}>{t.name || t.host}</b>{t.name && <small className="mono">{t.host}</small>}</span><AddrMenu value={t.host} /></span> },
                  { key: "kind", label: "Check", value: (t) => checkLabel(t), render: (t) => <span className="stack"><span className="nowrap">{checkLabel(t)} <small className="muted">every {t.interval_s}s</small></span>{t.note && <small className="muted ellipsis" style={{ maxWidth: 260, display: "block" }} title={t.note}>{t.note}</small>}</span> },
                  { key: "last_latency", label: "Last", num: true, render: (t) => (t.last_latency !== null ? `${t.last_latency} ms` : "—") },
                  { key: "avg_1h", label: "Avg 1 h", num: true, render: (t) => (t.avg_1h !== null ? `${t.avg_1h} ms` : "—") },
                  { key: "loss_1h", label: "Loss 1 h", num: true, render: (t) => (t.loss_1h !== null ? `${t.loss_1h}%` : "—") },
                  { key: "uptime_24h", label: "Uptime 24 h", num: true, render: (t) => (t.uptime_24h !== null ? `${t.uptime_24h}%` : "—") },
                  { key: "spark", label: "Last hour", value: () => "", render: (t) => <Spark values={t.spark} /> },
                  { key: "acts", label: "", value: () => "", render: (t) => (
                    <span className="nowrap" onClick={(e) => e.stopPropagation()}>
                      <button className="iconbtn sm" title="Check now" aria-label={`Check ${t.host} now`} onClick={() => post(`/api/monitor/${t.id}/check`, {}).then(() => setTimeout(load, 1500))}><Icon name="refresh" size={16} /></button>
                      <button className="iconbtn sm" title={t.enabled ? "Pause" : "Resume"} aria-label={t.enabled ? `Pause ${t.host}` : `Resume ${t.host}`} onClick={() => patch(`/api/monitor/${t.id}`, { enabled: !t.enabled }).then(load)}><Icon name={t.enabled ? "stop" : "play"} size={16} /></button>
                      <button className="iconbtn sm" title="Remove" aria-label={`Remove ${t.host}`} onClick={() => setRemoving(t)}><Icon name="trash" size={16} /></button>
                    </span>) },
                ]} />
              )}
            </section>
            {selected && (
              <section className="card">
                <div className="card-head"><h2>History · {selected.name || selected.host}</h2></div>
                <History key={selected.id} target={selected} />
              </section>
            )}
        </div>
      )}
      {removing && <ConfirmDialog title={`Stop monitoring ${removing.name || removing.host}?`} confirm="Remove" onClose={() => setRemoving(null)}
        onConfirm={async () => { await del(`/api/monitor/${removing.id}`); if (sel === removing.id) setSel(null); load(); }}>
        Its check history is deleted too. Use Pause instead to stop checking but keep the history.
      </ConfirmDialog>}
    </div>
  );
}
