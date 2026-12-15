import { ClearHistoryButton } from "../manage";
import { useCallback, useEffect, useState } from "react";
import { api, clock, dedupeJobs, Device, onEvent, post } from "../api";
import { useApp } from "../App";
import { Icon } from "../icons";
import { statusChip } from "../jobview";
import { Skeleton } from "../shell";
import { Btn, Chip, deviceIcon, deviceName, inCidr, PageHead, realName, Tile } from "../ui";

const MEDIUM_ICON: Record<string, string> = { LAN: "lan", "Wi-Fi": "wifi", "Bluetooth LE": "bluetooth", mDNS: "globe", SSDP: "globe" };

export default function Overview() {
  const { go, toast, status, runTool, network, tools } = useApp();
  const [o, setO] = useState<any>(null);
  const [devices, setDevices] = useState<Device[]>([]);

  const load = useCallback(() => {
    api("/api/overview").then(setO).catch(() => {});
    api<Device[]>("/api/devices").then(setDevices).catch(() => {});
  }, []);
  useEffect(() => { load(); return onEvent((m) => { if (m.type === "job" || m.type === "devices_changed" || m.type === "jobs_cleared") load(); }); }, [load]);

  if (!o) return <Skeleton rows={4} cards={4} />;
  const subnets = (o.networks || []).filter((n: any) => n.kind === "subnet");
  const pcSubnet = (status?.interfaces || []).find((i: any) => i.subnet && !i.ip.startsWith("127."))?.subnet as string | undefined;
  const target = network.value || subnets[0]?.value || pcSubnet;
  const discovered = o.jobs.some((j: any) => j.tool === "lan_discovery" && j.status === "done");

  const runDiscovery = async () => {
    if (!target) { go("tools/lan_discovery"); return; }
    try {
      await post("/api/jobs", { tool: "lan_discovery", params: { network: target } });
      toast(`Discovery started on ${target}`);
    } catch (e: any) { toast(e.message, "bad"); }
  };

  const steps = [
    { done: discovered, text: "Run your first discovery", act: runDiscovery },
    { done: !!status?.oui, text: "Download the vendor lists", act: () => go("tools/mac_vendor") },
    { done: !!status?.nmap, text: "Install Nmap for deeper port scans (optional)", act: () => go("tools/install_component") },
  ];
  const doneCount = steps.filter((s) => s.done).length;
  const mediums = Object.entries(o.by_medium as Record<string, number>).sort((a, b) => b[1] - a[1]);
  const maxMedium = Math.max(1, ...mediums.map((m) => m[1]));
  const attention = [
    ...(o.new > 0 ? [{ icon: "alert", tone: "warn" as const, t: `${o.new} new device${o.new > 1 ? "s" : ""} in the last hour`, s: "Joined after the first discovery", b: "Review", act: () => go("devices") }] : []),
    ...(status && !status.admin ? [{ icon: "lock", tone: "accent" as const, t: "Running without admin rights", s: "Some process details and Nmap SYN scans are limited", b: "Restart as administrator", act: () => go("settings/addons") }] : []),
  ];
  // counts and the map follow the active network (top bar); all networks when none is known yet
  const here = target ? devices.filter((d) => inCidr(d.ip, target)) : devices;
  const newHere = here.filter((d) => d.is_new).length;
  const mapDevices = here.filter((d) => d.ip).slice(0, 8);

  return (
    <div className="page">
      <PageHead title="Overview" sub={target ? `${target} · ${here.length} ${here.length === 1 ? "device" : "devices"} on this network${devices.length > here.length ? ` · ${devices.length} on all networks` : ""}` : `${devices.length} devices known`}>
        <Btn kind="primary" icon="refresh" onClick={runDiscovery}>Scan network</Btn>
      </PageHead>

      <div className="grid g4">
        {[
          { t: target ? "Devices on this network" : "Devices", v: here.length, sub: newHere ? `${newHere} new in the last hour` : `${here.filter((d) => d.owned).length} labelled mine`, tone: newHere ? "warn" : "" },
          { t: "Active connections", v: o.connections.established, sub: `${o.connections.processes} processes`, tone: "" },
          { t: "Open alerts", v: o.alerts || 0, sub: o.alerts ? "See Monitor" : "All clear", tone: o.alerts ? "warn" : "ok" },
          { t: "Listening ports", v: o.connections.listening, sub: "On this PC", tone: "" },
        ].map((k) => (
          <section className="card stat-card" key={k.t}>
            <div className="stat-label">{k.t}</div>
            <div className="stat">{k.v}</div>
            <div className={`stat-sub ${k.tone}`}>{k.sub}</div>
          </section>
        ))}
      </div>

      {attention.length > 0 && (
        <section className="card attention">
          <div className="card-head"><h2>Needs attention</h2><Chip tone="warn">{attention.length}</Chip></div>
          {attention.map((a) => (
            <div key={a.t} className="list-row" style={{ gap: 14 }}>
              <Tile icon={a.icon} tone={a.tone} size={36} />
              <div className="grow"><div style={{ fontWeight: 600 }}>{a.t}</div><div className="muted" style={{ fontSize: 12 }}>{a.s}</div></div>
              <Btn sm onClick={a.act}>{a.b}</Btn>
            </div>
          ))}
        </section>
      )}

      <div className="grid g3">
        <section className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-head"><h2>Network map</h2><a href="#/devices">Open devices</a></div>
          <div style={{ position: "relative", height: 300, borderRadius: 10, background: "var(--surface2)", border: "1px solid var(--border)", overflow: "hidden" }}>
            {mapDevices.length === 0 ? (
              <div className="empty" style={{ paddingTop: 60 }}>No devices on {target || "this network"} yet.<div style={{ marginTop: 12 }}><Btn icon="refresh" onClick={runDiscovery}>Scan network</Btn></div></div>
            ) : (
              <>
                <svg style={{ position: "absolute", inset: 0, width: "100%", height: "100%" }} viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
                  {mapDevices.map((d, i) => {
                    const a = (i / mapDevices.length) * Math.PI * 2 - Math.PI / 2;
                    return <line key={d.id} x1="50" y1="50" x2={50 + 38 * Math.cos(a)} y2={50 + 38 * Math.sin(a)} stroke="var(--border2)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />;
                  })}
                </svg>
                <MapNode x={50} y={50} icon="cpu" name="This PC" sub={(status?.interfaces || []).find((i: any) => inCidr(i.ip, target))?.ip || status?.interfaces?.[0]?.ip || ""} tone="accent" />
                {mapDevices.map((d, i) => {
                  const a = (i / mapDevices.length) * Math.PI * 2 - Math.PI / 2;
                  const named = realName(d);
                  return <MapNode key={d.id} x={50 + 38 * Math.cos(a)} y={50 + 38 * Math.sin(a)} icon={deviceIcon(d)} name={named || deviceName(d)}
                    sub={named ? d.ip || "" : d.vendor || ""} mono={!named}
                    tone={d.owned ? "ok" : d.is_new ? "warn" : "neutral"} onClick={() => go(`devices/${encodeURIComponent(d.ip || "")}`)} />;
                })}
              </>
            )}
          </div>
        </section>
        <div className="stackcol">
        <section className="card">
          <div className="card-head"><h2>Quick actions</h2><span className="kbd" title="Press Ctrl+K anywhere">Ctrl K</span></div>
          <div style={{ display: "grid", gap: 10 }}>
            {[
              { icon: "investigate", t: "Host dossier", s: "Everything about an IP, name or range", act: () => go("investigate") },
              { icon: "pulse", t: "Ping sweep", s: "Find live hosts", act: () => (target ? runTool("ping", { host: target }, false) : go("tools/ping")) },
              { icon: "capture", t: "Capture packets", s: "All traffic or one program", act: () => go("tools/packet_capture") },
              { icon: "route", t: "Traceroute", s: "Map the path", act: () => go("tools/traceroute") },
            ].map((q) => (
              <button key={q.t} type="button" className="quick" onClick={q.act}>
                <Tile icon={q.icon} tone="accent" size={36} />
                <span style={{ minWidth: 0 }}><b>{q.t}</b><small>{q.s}</small></span>
              </button>
            ))}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><h2>Devices by medium</h2></div>
          {mediums.length === 0 && <div className="muted">Nothing discovered yet.</div>}
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            {mediums.map(([m, n]) => (
              <div key={m}>
                <div className="row"><Tile icon={MEDIUM_ICON[m] || "devices"} size={28} /><span style={{ flex: 1 }}>{m}</span><b>{n}</b></div>
                <div className="bar" style={{ marginTop: 6 }}><div style={{ width: `${Math.round((n / maxMedium) * 100)}%` }} /></div>
              </div>
            ))}
          </div>
        </section>
        </div>
      </div>

      <div className="grid g3">
        <TopRisks go={go} />
        <Watching go={go} />
      </div>

      <div className="grid g3">
        <section className="card" style={{ gridColumn: doneCount < steps.length ? "span 2" : "1 / -1" }}>
          <div className="card-head"><h2>Recent activity</h2><span className="row" style={{ gap: 10 }}>{o.jobs.length > 0 && <ClearHistoryButton onDone={load} />}<a href="#/jobs">All runs</a></span></div>
          {o.jobs.length === 0 && <div className="muted">No jobs run yet.</div>}
          {dedupeJobs(o.jobs).slice(0, 5).map((j: any) => (
            <a key={j.id} href={`#/jobs/${j.id}`} className="row" style={{ padding: "8px 0", color: "var(--text)", gap: 12 }}>
              <span className="muted mono" style={{ width: 64 }}>{clock(j.started)}</span>
              <span style={{ flex: 1, minWidth: 0 }}><b style={{ fontWeight: 600 }}>{tools.find((t) => t.id === j.tool)?.name || j.tool.replace(/_/g, " ")}</b><br /><span className="muted" style={{ fontSize: 12 }}>{j.summary || j.error || "Running…"}</span></span>
              {statusChip(j.status)}
            </a>
          ))}
        </section>
        {doneCount < steps.length && <section className="card">
          <div className="card-head"><h2>Getting started</h2><span className="muted" style={{ fontSize: 12 }}>{doneCount} of {steps.length}</span></div>
          <div className="bar" style={{ marginBottom: 16 }}><div style={{ width: `${(doneCount / steps.length) * 100}%`, background: "var(--ok)" }} /></div>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {steps.map((s) => (
              <button key={s.text} type="button" onClick={s.act} className="row" style={{ background: "none", border: 0, padding: 0, cursor: "pointer", textAlign: "left", color: s.done ? "var(--text2)" : "var(--text)" }}>
                {s.done
                  ? <span style={{ width: 20, height: 20, borderRadius: "50%", background: "var(--ok)", color: "#fff", display: "inline-flex", alignItems: "center", justifyContent: "center" }}><Icon name="check" size={12} stroke={3} /></span>
                  : <span style={{ width: 18, height: 18, borderRadius: "50%", border: "1.5px solid var(--border2)" }} />}
                <span style={s.done ? { textDecoration: "line-through" } : { fontWeight: 500 }}>{s.text}</span>
              </button>
            ))}
          </div>
        </section>}
      </div>
    </div>
  );
}

function MapNode({ x, y, icon, name, sub, tone, onClick, mono }: { x: number; y: number; icon: string; name: string; sub: string; tone: any; onClick?: () => void; mono?: boolean }) {
  return (
    <button type="button" onClick={onClick} style={{ position: "absolute", left: `${x}%`, top: `${y}%`, transform: "translate(-50%, -50%)",
      display: "flex", alignItems: "center", gap: 8, padding: "6px 10px 6px 6px", background: "var(--surface)", cursor: onClick ? "pointer" : "default",
      border: `1px solid ${tone === "warn" ? "var(--warn)" : "var(--border2)"}`, borderRadius: 10, boxShadow: "var(--shadow)", whiteSpace: "nowrap", color: "var(--text)" }}>
      <Tile icon={icon} size={28} tone={tone} />
      <span style={{ display: "flex", flexDirection: "column", lineHeight: 1.25, textAlign: "left" }}>
        <span className={mono ? "mono" : ""} style={{ fontWeight: 600, fontSize: 12, maxWidth: 140, overflow: "hidden", textOverflow: "ellipsis" }}>{name}</span>
        {sub && <span className={`muted ${mono ? "" : "mono"}`} style={{ fontSize: 11, maxWidth: 140, overflow: "hidden", textOverflow: "ellipsis" }}>{sub}</span>}
      </span>
    </button>
  );
}

const SEV_TONE: Record<string, any> = { critical: "bad", high: "bad", medium: "warn", low: "neutral", info: "neutral" };

/** The worst findings from the latest dossier of each host in the last 30 days. */
function TopRisks({ go }: { go: (p: string) => void }) {
  const [r, setR] = useState<any>(null);
  useEffect(() => {
    const f = () => api("/api/risks?days=30&limit=6").then(setR).catch(() => setR({ total: 0, hosts: 0, findings: [], counts: {} }));
    f(); return onEvent((m) => { if (m.type === "job" && m.job?.tool === "investigate" && m.job?.status !== "running") f(); });
  }, []);
  const order = ["critical", "high", "medium", "low"];
  return (
    <section className="card" style={{ gridColumn: "span 2" }}>
      <div className="card-head"><h2>Top risks</h2>
        <span className="row" style={{ gap: 6 }}>{r && order.filter((k) => r.counts?.[k]).map((k) => <Chip key={k} sm tone={SEV_TONE[k]}>{r.counts[k]} {k}</Chip>)}
          <a href="#/investigate">Host dossier</a></span></div>
      {!r ? <div className="muted">Loading…</div> : r.hosts === 0 ? (
        <div className="muted">No host dossiers in the last 30 days. Build one to see its risks here.</div>
      ) : r.total === 0 ? (
        <div className="row" style={{ gap: 8 }}><Chip tone="ok" icon="check">No findings</Chip><span className="muted">across {r.hosts} host{r.hosts === 1 ? "" : "s"} checked in the last 30 days</span></div>
      ) : r.findings.map((f: any) => (
        <button key={`${f.ip}-${f.id}`} type="button" className="list-row clickrow" style={{ width: "100%", background: "none", border: 0, color: "var(--text)", textAlign: "left", font: "inherit" }}
          onClick={() => go(`investigate/${encodeURIComponent(f.ip)}`)}>
          <span style={{ width: 66, flex: "none" }}><Chip tone={SEV_TONE[f.severity]} sm>{f.severity}</Chip></span>
          <span className="grow ellipsis"><b style={{ fontWeight: 600 }}>{f.title}</b></span>
          <span className="mono muted" style={{ fontSize: 12 }}>{f.name ? `${f.name} · ` : ""}{f.ip}</span>
        </button>
      ))}
    </section>
  );
}

/** What runs in the background while the app is open: Monitor checks, scheduled re-checks, network watch. */
function Watching({ go }: { go: (p: string) => void }) {
  const [mon, setMon] = useState<any[] | null>(null);
  const [rc, setRc] = useState<any[]>([]);
  const [watch, setWatch] = useState<any>(null);
  useEffect(() => {
    api<any[]>("/api/monitor").then(setMon).catch(() => setMon([]));
    api<any[]>("/api/rechecks").then(setRc).catch(() => {});
    api("/api/watch").then(setWatch).catch(() => {});
  }, []);
  const down = (mon || []).filter((m) => m.status === "down").length;
  const rows: [string, string, string, string, any][] = [
    ["gauge", "Device checks", mon === null ? "…" : mon.length ? `${mon.length} device${mon.length === 1 ? "" : "s"}${down ? `, ${down} down` : ", all up"}` : "None", "monitor", down ? "bad" : mon?.length ? "ok" : "neutral"],
    ["refresh", "Re-checks", rc.length ? `${rc.length} scheduled` : "None", "monitor/rechecks", rc.some((x) => x.last_changes > 0) ? "warn" : rc.length ? "ok" : "neutral"],
    ["broadcast", "Network watch", watch ? (watch.settings?.enabled ? (watch.status?.running ? "On" : "Starting") : "Off") : "…", "monitor/watch", watch?.settings?.enabled ? "ok" : "neutral"],
  ];
  return (
    <section className="card">
      <div className="card-head"><h2>Watching</h2><a href="#/monitor">Monitor</a></div>
      {rows.map(([icon, label, text, href, tone]) => (
        <button key={label} type="button" className="list-row clickrow" style={{ width: "100%", background: "none", border: 0, color: "var(--text)", textAlign: "left", font: "inherit" }} onClick={() => go(href)}>
          <Icon name={icon} size={16} /><span className="grow">{label}</span><Chip sm tone={tone}>{text}</Chip>
        </button>
      ))}
    </section>
  );
}
