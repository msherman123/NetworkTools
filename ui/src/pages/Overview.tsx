import { ClearHistoryButton } from "../manage";
import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { ago, api, clock, dedupeJobs, del, Device, Job, onEvent, patch, post } from "../api";
import { useApp } from "../App";
import { Icon } from "../icons";
import { statusChip } from "../jobview";
import { Skeleton } from "../shell";
import { ctxMenu, MenuSpec, openMenu } from "../menu";
import { categorize, CATEGORIES, catOf, LayoutToggle, MapLegend, NetworkMap, nodeIcon, useMapPrefs } from "../netmap";
import { Btn, Chip, Collapsible, deviceName, inCidr, PageHead, realName, Tile, Tone } from "../ui";
import { webPort } from "./Devices";
import OverviewB from "./OverviewB";

/* Overview: the network at a glance.
 * Order on the page is key information first: the health strip, then the map with what needs a look beside it,
 * then the details (risks, background checks, recent runs) in a fold that remembers whether it is open.
 * Native Windows app: map nodes, attention items and recent runs have right-click menus (see each *Menu below);
 * the health strip cells are left-click shortcuts; the header's More button is a ready-made menu-bar menu. */

const MEDIUM_ICON: Record<string, string> = { LAN: "lan", "Wi-Fi": "wifi", "Bluetooth LE": "bluetooth", mDNS: "globe", SSDP: "globe" };
export const SEV_TONE: Record<string, Tone> = { critical: "bad", high: "bad", medium: "warn", low: "neutral", info: "neutral" };

/** Everything both Overview designs show: data, actions and right-click menus. Null until the first load. */
export function useOverview() {
  const { go, toast, status, runTool, network, tools } = useApp();
  const [o, setO] = useState<any>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [risks, setRisks] = useState<any>(null);
  const [mon, setMon] = useState<any[] | null>(null);
  const [prefs, setPrefs] = useMapPrefs();
  const [selId, setSelId] = useState<number | null>(null);

  const load = useCallback(() => {
    api("/api/overview").then(setO).catch(() => {});
    api<Device[]>("/api/devices").then(setDevices).catch(() => {});
  }, []);
  const loadRisks = useCallback(() => api("/api/risks?days=30&limit=6").then(setRisks).catch(() => setRisks({ total: 0, hosts: 0, findings: [], counts: {} })), []);
  useEffect(() => {
    load(); loadRisks();
    api<any[]>("/api/monitor").then(setMon).catch(() => setMon([]));
    return onEvent((m) => {
      if (m.type === "job" || m.type === "devices_changed" || m.type === "jobs_cleared") load();
      if (m.type === "job" && m.job?.tool === "investigate" && m.job?.status !== "running") loadRisks();
    });
  }, [load, loadRisks]);

  const subnets = (o?.networks || []).filter((n: any) => n.kind === "subnet");
  const ifaces: any[] = status?.interfaces || [];
  const pcSubnet = ifaces.find((i) => i.subnet && !i.ip.startsWith("127."))?.subnet as string | undefined;
  const target: string | undefined = network.value || subnets[0]?.value || pcSubnet;
  const pcIp = ifaces.find((i) => inCidr(i.ip, target))?.ip || ifaces[0]?.ip || "";
  const here = useMemo(() => (target ? devices.filter((d) => inCidr(d.ip, target)) : devices.filter((d) => d.ip)), [devices, target]);
  const nearby = devices.filter((d) => !d.ip);
  const sel = devices.find((d) => d.id === selId) || null;

  if (!o) return null;

  const jobs: Job[] = o.jobs || [];
  const lastScan = jobs.find((j) => j.tool === "lan_discovery" && j.status === "done");
  const newHere = here.filter((d) => d.is_new);
  const mineHere = here.filter((d) => d.owned).length;
  const down = (mon || []).filter((m) => m.status === "down");
  const serious = (risks?.counts?.critical || 0) + (risks?.counts?.high || 0);

  const runDiscovery = async () => {
    if (!target) { go("tools/lan_discovery"); return; }
    try { await post("/api/jobs", { tool: "lan_discovery", params: { network: target } }); toast(`Discovery started on ${target}`); }
    catch (e: any) { toast(e.message, "bad"); }
  };
  const act = (fn: () => Promise<any>, ok: string) => fn().then(() => { toast(ok); load(); }).catch((e: any) => toast(e.message, "bad"));
  const copy = (v: string, what: string) => { navigator.clipboard.writeText(v); toast(`Copied the ${what}`); };
  const connect = (d: Device) => d.ip && go(`connect/${encodeURIComponent(d.ip)}`);

  // right-click on a device anywhere on this page (map node, attention item): the same actions as on the Devices page
  const deviceMenu = (d: Device): MenuSpec => {
    const ip = d.ip, web = webPort(d);
    return { label: `Actions for ${deviceName(d)}`, head: deviceName(d), width: 240, items: [
      { icon: "info", label: selId === d.id ? "Hide details" : "Details", onClick: () => setSelId(selId === d.id ? null : d.id) },
      ip && { icon: "connect", label: "Connect", hint: "Double-click", onClick: () => connect(d) },
      ip && { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(ip)}`) },
      ip && { icon: "scan", label: "Scan ports", onClick: () => runTool("port_scan", { target: ip }) },
      ip && { icon: "pulse", label: "Ping", onClick: () => runTool("ping", { host: ip }) },
      ip && web && { icon: "external", label: `Open web UI :${web.port}`, onClick: () => act(() => post("/api/connect", { kind: "web", host: ip, port: web.port, scheme: web.scheme }), "Opened the web UI in your browser") },
      "-",
      { icon: "shield", label: d.owned ? "Remove the Mine label" : "Label as mine", onClick: () => act(() => patch(`/api/devices/${d.id}`, { owned: !d.owned }), d.owned ? "Label removed" : "Labelled as mine") },
      { icon: "devices", label: "Show on the Devices page", onClick: () => go(`devices/${encodeURIComponent(ip || d.mac || deviceName(d))}`) },
      "-",
      ip && { icon: "copy", label: "Copy IP address", onClick: () => copy(ip, "IP address") },
      d.mac && { icon: "copy", label: "Copy MAC", onClick: () => copy(d.mac!, "MAC") },
      "-",
      { icon: "trash", label: "Forget device", danger: true, title: "Removes it from the list; it comes back if it is seen again",
        onClick: () => act(() => del(`/api/devices/${d.id}`), "Device removed").then(() => { if (selId === d.id) setSelId(null); }) },
    ] };
  };
  // right-click on the empty map: layout, filter and labels, plus a rescan
  const canvasMenu = (): MenuSpec => ({ label: "Map options", head: "Network map", width: 240, items: [
    { icon: "refresh", label: "Scan network", onClick: runDiscovery },
    "-", { heading: "Layout" },
    { label: "Radial", checked: prefs.layout === "radial", onClick: () => setPrefs({ layout: "radial" }) },
    { label: "Tiered by type", checked: prefs.layout === "tiered", onClick: () => setPrefs({ layout: "tiered" }) },
    "-", { heading: "Show" },
    { label: "All devices", checked: prefs.filter === "all", onClick: () => setPrefs({ filter: "all" }) },
    { label: "Mine", checked: prefs.filter === "mine", onClick: () => setPrefs({ filter: "mine" }) },
    { label: "New", checked: prefs.filter === "new", onClick: () => setPrefs({ filter: "new" }) },
    { label: "Not labelled", checked: prefs.filter === "unlabelled", onClick: () => setPrefs({ filter: "unlabelled" }) },
    "-",
    { label: "Show addresses", checked: prefs.addresses, onClick: () => setPrefs({ addresses: !prefs.addresses }) },
  ] });
  // right-click on a recent run
  const runMenu = (j: Job): MenuSpec => ({ label: "Run options", head: toolName(j.tool), width: 240, items: [
    { icon: "jobs", label: "Show results", onClick: () => go(`jobs/${j.id}`) },
    { icon: "play", label: "Run again", disabled: j.status === "running", onClick: () => runTool(j.tool, j.params || {}) },
    { icon: "edit", label: "Open tool with these settings", onClick: () => runTool(j.tool, j.params || {}, false) },
  ] });
  const toolName = (id: string) => tools.find((t) => t.id === id)?.name || id.replace(/_/g, " ");
  const moreMenu = (el: HTMLElement) => openMenu({ label: "More actions", width: 230, items: [
    { icon: "investigate", label: "Host dossier", onClick: () => go("investigate") },
    { icon: "route", label: "Traceroute", onClick: () => go("tools/traceroute") },
    { icon: "capture", label: "Capture packets", onClick: () => go("tools/packet_capture") },
    "-",
    { icon: "wifi", label: "Wi-Fi scan", onClick: () => go("tools/wifi_scan") },
    { icon: "bluetooth", label: "Bluetooth scan", onClick: () => go("tools/ble_scan") },
    "-",
    { icon: "search", label: "Search all tools", hint: "Ctrl K", onClick: () => go("tools") },
  ] }, el);

  // what needs a look, most important first
  const attention: { key: string; icon: string; tone: Tone; t: string; s: string; b?: string; act?: () => void; device?: Device }[] = [
    ...(serious ? [{ key: "risk", icon: "shield", tone: "bad" as Tone, t: `${serious} serious finding${serious === 1 ? "" : "s"}`, s: "Critical or high, from host dossiers in the last 30 days", b: "Review", act: () => go("investigate") }] : []),
    ...down.slice(0, 3).map((m) => ({ key: `down${m.id}`, icon: "gauge", tone: "bad" as Tone, t: `${m.name || m.host} is down`, s: `Device check · ${m.host}`, b: "Open", act: () => go("monitor") })),
    ...newHere.slice(0, 4).map((d) => ({ key: `new${d.id}`, icon: nodeIcon(d, categorize(d)), tone: "warn" as Tone, t: realName(d) || d.ip || deviceName(d),
      s: `${[realName(d) ? d.ip : null, d.vendor].filter(Boolean).join(" · ")} · joined ${ago(d.first_seen)} ago`, device: d })),
    ...(newHere.length > 4 ? [{ key: "newmore", icon: "devices", tone: "warn" as Tone, t: `${newHere.length - 4} more new devices`, s: "Joined in the last hour", b: "Review", act: () => go("devices") }] : []),
    ...(o.alerts ? [{ key: "alerts", icon: "bell", tone: "warn" as Tone, t: `${o.alerts} unread alert${o.alerts === 1 ? "" : "s"}`, s: "From Monitor and Network watch", b: "Open", act: () => go("monitor") }] : []),
    ...(status && !status.admin ? [{ key: "admin", icon: "lock", tone: "accent" as Tone, t: "Running without admin rights", s: "Some process details and Nmap SYN scans are limited", b: "Fix", act: () => go("settings/addons") }] : []),
  ];
  const setup = [
    { done: !!lastScan, text: "Run your first discovery", act: runDiscovery },
    { done: !!status?.oui, text: "Download the vendor lists", act: () => go("tools/mac_vendor") },
    { done: !!status?.nmap, text: "Install Nmap for deeper scans", act: () => go("settings/addons") },
  ].filter((s) => !s.done);

  // composition of this network by device type
  const byCat = CATEGORIES.map((c) => ({ ...c, n: here.filter((d) => categorize(d) === c.id).length })).filter((c) => c.n > 0);
  const mediums = Object.entries(o.by_medium as Record<string, number>).sort((a, b) => b[1] - a[1]);

  const cells = [
    { icon: "devices", label: "Devices", v: here.length, sub: newHere.length ? `+${newHere.length} new` : target ? `on ${target}` : "known", tone: newHere.length ? "warn" : "", href: "devices" },
    { icon: "shield", label: "Labelled mine", v: mineHere, sub: here.length ? `${Math.round((mineHere / here.length) * 100)}% of this network` : "none yet", tone: "", href: "owned", pct: here.length ? mineHere / here.length : 0 },
    { icon: "connections", label: "Connections", v: o.connections.established, sub: `${o.connections.external ?? 0} to the internet`, tone: "", href: "connections" },
    { icon: "broadcast", label: "Listening ports", v: o.connections.listening, sub: "on this PC", tone: "", href: "connections" },
    { icon: "bell", label: "Alerts", v: o.alerts || 0, sub: o.alerts ? "unread" : "all clear", tone: o.alerts ? "warn" : "ok", href: "monitor" },
  ];
  return { o, devices, risks, mon, prefs, setPrefs, selId, setSelId, target, pcIp, here, nearby, sel, jobs, lastScan, newHere, mineHere,
    serious, runDiscovery, act, connect, deviceMenu, canvasMenu, runMenu, toolName, moreMenu, attention, setup, byCat, mediums, cells, load,
    go, runTool, status };
}

/** Design A: summary strip, map with a side column, details in a fold. */
function OverviewA({ v }: { v: NonNullable<ReturnType<typeof useOverview>> }) {
  const { risks, mon, prefs, setPrefs, selId, setSelId, target, pcIp, here, nearby, sel, jobs, lastScan, newHere,
    runDiscovery, act, connect, deviceMenu, canvasMenu, runMenu, toolName, moreMenu, attention, setup, byCat, mediums, cells, load, go, runTool } = v;

  return (
    <div className="page ov">
      <PageHead title="Overview" sub="Your network at a glance: what is on it, what this PC is talking to, and what needs a look.">
        <Btn kind="ghost" icon="pulse" onClick={() => (target ? runTool("ping", { host: target }, false) : go("tools/ping"))}>Ping sweep</Btn>
        <button type="button" className="btn ghost icon-only" aria-label="More actions" title="More actions" onClick={(e) => moreMenu(e.currentTarget)}><Icon name="more" size={16} /></button>
        <Btn kind="primary" icon="refresh" onClick={runDiscovery}>Scan network</Btn>
      </PageHead>

      <section className="card ov-strip" aria-label="Summary">
        {cells.map((c) => (
          <button key={c.label} type="button" className="ov-cell" onClick={() => go(c.href)} title={`Open ${c.label.toLowerCase()}`}>
            <span className="ov-cell-label"><Icon name={c.icon} size={14} />{c.label}</span>
            <span className="ov-cell-value">{c.v}
              {c.pct !== undefined && <span className="ov-meter" aria-hidden="true"><span style={{ width: `${Math.round(c.pct * 100)}%` }} /></span>}
            </span>
            <span className={`ov-cell-sub ${c.tone}`}>{c.sub}</span>
          </button>
        ))}
      </section>

      <div className="ov-main">
        <section className="card ov-map">
          <div className="ov-map-head">
            <div style={{ minWidth: 0 }}>
              <h2>Network map</h2>
              <div className="ov-map-sub">
                {target ? <span className="mono">{target}</span> : "All networks"}
                <span className="dot-sep" />{here.length} {here.length === 1 ? "device" : "devices"}
                <span className="dot-sep" />{lastScan ? `Scanned ${ago(lastScan.finished || lastScan.started)}${ago(lastScan.finished || lastScan.started) === "now" ? "" : " ago"}` : "Not scanned yet"}
              </div>
            </div>
            <div className="row" style={{ gap: 8 }}>
            <div className="seg" role="tablist" aria-label="Show">
              {([["all", "All"], ["mine", "Mine"], ["new", "New"], ["unlabelled", "Not labelled"]] as const).map(([v, l]) => (
                <button key={v} role="tab" aria-selected={prefs.filter === v} className={prefs.filter === v ? "on" : ""} onClick={() => setPrefs({ filter: v })}>
                  {l}{v === "new" && newHere.length > 0 && <span className="seg-count">{newHere.length}</span>}
                </button>
              ))}
            </div>
            <LayoutToggle value={prefs.layout} onChange={(layout) => setPrefs({ layout })} />
            </div>
          </div>
          <div className="ov-map-body">
            {here.length === 0 ? (
              <div className="nm nm-empty">
                <div className="nm-empty-art"><Icon name="discover" size={28} /></div>
                <h3>No devices on {target || "this network"} yet</h3>
                <p className="muted">A discovery finds everything that answers on your network. It takes about a minute.</p>
                <Btn kind="primary" icon="refresh" onClick={runDiscovery}>Scan network</Btn>
              </div>
            ) : (
              <NetworkMap devices={here} pcIp={pcIp} target={target} prefs={prefs} selected={selId} onSelect={setSelId}
                onOpen={connect} deviceMenu={deviceMenu} canvasMenu={canvasMenu} onMore={() => go("devices")} />
            )}
            {sel && <DevicePanel d={sel} onClose={() => setSelId(null)} menu={deviceMenu}
              onConnect={() => connect(sel)} onDossier={() => sel.ip && go(`investigate/${encodeURIComponent(sel.ip)}`)}
              onScan={() => sel.ip && runTool("port_scan", { target: sel.ip })}
              onMine={() => act(() => patch(`/api/devices/${sel.id}`, { owned: !sel.owned }), sel.owned ? "Label removed" : "Labelled as mine")} />}
          </div>
          <div className="ov-nearby">
            <MapLegend />
            {nearby.length > 0 && <>
              <span className="ov-nearby-label" style={{ marginLeft: "auto" }}><Icon name="broadcast" size={14} />Nearby, not on this network</span>
              <div className="ov-nearby-list">
                {nearby.slice(0, 8).map((d) => (
                  <button key={d.id} type="button" className="ov-pill" onClick={() => go(`devices/${encodeURIComponent(d.bt_address || d.bssid || deviceName(d))}`)} {...ctxMenu(() => deviceMenu(d))}>
                    <Icon name={d.mediums.includes("Wi-Fi") ? "wifi" : "bluetooth"} size={13} />{deviceName(d)}
                  </button>
                ))}
                {nearby.length > 8 && <a href="#/devices" className="ov-pill more">+{nearby.length - 8}</a>}
              </div>
            </>}
          </div>
        </section>

        <div className="ov-side">
          <section className="card">
            <div className="card-head"><h2>Needs attention</h2>{attention.length > 0 ? <Chip tone="warn" sm>{attention.length}</Chip> : <Chip tone="ok" sm icon="check">All clear</Chip>}</div>
            {attention.length === 0 && (
              <div className="ov-clear"><Tile icon="check" tone="ok" size={36} /><div><b>Nothing needs a look</b><div className="muted">No new devices, alerts or serious findings.</div></div></div>
            )}
            <div className="ov-att">
              {attention.map((a) => (
                <div key={a.key} className={`ov-att-row tone-${a.tone}`} {...(a.device ? ctxMenu(() => deviceMenu(a.device!)) : {})}>
                  <Tile icon={a.icon} tone={a.tone} size={32} />
                  <div className="grow" style={{ minWidth: 0 }}>
                    <div className={`ov-att-t ${a.device && !realName(a.device) ? "mono" : ""}`}>{a.t}</div>
                    <div className="ov-att-s">{a.s}</div>
                  </div>
                  {a.device ? (
                    <span className="row" style={{ gap: 4 }}>
                      <Btn sm kind="ghost" title="Show on the map" onClick={() => setSelId(a.device!.id)}>View</Btn>
                      <Btn sm icon="shield" title="Label as mine" onClick={() => act(() => patch(`/api/devices/${a.device!.id}`, { owned: true }), "Labelled as mine")}>Mine</Btn>
                    </span>
                  ) : a.b && <Btn sm onClick={a.act}>{a.b}</Btn>}
                </div>
              ))}
            </div>
            {setup.length > 0 && (
              <div className="ov-setup">
                <div className="ov-setup-head">Finish setting up <span>{3 - setup.length} of 3 done</span></div>
                {setup.map((s) => (
                  <button key={s.text} type="button" className="ov-setup-row" onClick={s.act}><span className="ring" />{s.text}<Icon name="chev" size={13} /></button>
                ))}
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-head"><h2>On this network</h2><a href="#/devices">Devices</a></div>
            {byCat.length === 0 ? <div className="muted">Nothing discovered yet.</div> : (
              <>
                <div className="ov-stack" role="img" aria-label={byCat.map((c) => `${c.label} ${c.n}`).join(", ")}>
                  {byCat.map((c) => <span key={c.id} style={{ flex: c.n, background: c.color }} title={`${c.label}: ${c.n}`} />)}
                </div>
                <div className="ov-legend">
                  {byCat.map((c) => (
                    <div key={c.id} className="ov-legend-row">
                      <span className="nm-swatch" style={{ background: c.color }} /><span className="grow">{c.label}</span>
                      <b>{c.n}</b><span className="muted ov-pct">{Math.round((c.n / here.length) * 100)}%</span>
                    </div>
                  ))}
                </div>
              </>
            )}
            {mediums.length > 0 && (
              <div className="ov-mediums">
                <span className="muted">Seen over</span>
                {mediums.map(([m, n]) => <span key={m} className="ov-medium"><Icon name={MEDIUM_ICON[m] || "devices"} size={13} />{m}<b>{n}</b></span>)}
              </div>
            )}
          </section>
        </div>
      </div>

      <Collapsible variant="section" title="Risks and activity" storeKey="ov-details" defaultOpen
        hint={`${risks?.total ? `${risks.total} finding${risks.total === 1 ? "" : "s"} · ` : ""}${jobs.length} recent run${jobs.length === 1 ? "" : "s"}`}>
        <div className="grid g3">
          <section className="card" style={{ gridColumn: "span 2" }}>
            <div className="card-head"><h2>Top risks</h2>
              <span className="row" style={{ gap: 6 }}>{risks && ["critical", "high", "medium", "low"].filter((k) => risks.counts?.[k]).map((k) => <Chip key={k} sm tone={SEV_TONE[k]}>{risks.counts[k]} {k}</Chip>)}
                <a href="#/investigate">Host dossier</a></span></div>
            {!risks ? <div className="muted">Loading…</div> : risks.hosts === 0 ? (
              <div className="ov-clear"><Tile icon="investigate" size={36} /><div><b>No host dossiers yet</b><div className="muted">Build one for any device and its risks show here.</div></div></div>
            ) : risks.total === 0 ? (
              <div className="ov-clear"><Tile icon="check" tone="ok" size={36} /><div><b>No findings</b><div className="muted">across {risks.hosts} host{risks.hosts === 1 ? "" : "s"} checked in the last 30 days</div></div></div>
            ) : risks.findings.map((f: any) => (
              <button key={`${f.ip}-${f.id}`} type="button" className="list-row clickrow ov-row" onClick={() => go(`investigate/${encodeURIComponent(f.ip)}`)}>
                <span className={`sev-bar ${SEV_TONE[f.severity]}`} />
                <span className="grow ellipsis"><b style={{ fontWeight: 600 }}>{f.title}</b></span>
                <Chip tone={SEV_TONE[f.severity]} sm>{f.severity}</Chip>
                <span className="mono muted ov-row-addr">{f.name ? `${f.name} · ` : ""}{f.ip}</span>
              </button>
            ))}
          </section>
          <Watching go={go} mon={mon} />
        </div>
        <section className="card">
          <div className="card-head"><h2>Recent activity</h2><span className="row" style={{ gap: 10 }}>{jobs.length > 0 && <ClearHistoryButton onDone={load} />}<a href="#/jobs">Run history</a></span></div>
          {jobs.length === 0 && <div className="muted">No runs yet. Tools you run show here.</div>}
          <div className="ov-runs">
            {dedupeJobs(jobs).slice(0, 6).map((j) => (
              <a key={j.id} href={`#/jobs/${j.id}`} className="ov-run" {...ctxMenu(() => runMenu(j))}>
                <span className={`ov-run-dot ${j.status}`} />
                <span className="ov-run-tool">{toolName(j.tool)}</span>
                <span className="mono muted ov-run-target ellipsis">{j.params?.network || j.params?.host || j.params?.target || ""}</span>
                <span className="muted ellipsis ov-run-sum">{j.summary || j.error || "Running…"}</span>
                <span className="muted mono ov-run-time">{clock(j.started)}</span>
                {statusChip(j.status)}
              </a>
            ))}
          </div>
        </section>
      </Collapsible>
    </div>
  );
}

/** The selected map node: key facts and the main actions, over the right edge of the map. */
export function DevicePanel({ d, onClose, menu, onConnect, onDossier, onScan, onMine, inline }: {
  inline?: boolean; d: Device; onClose: () => void; menu: (d: Device) => MenuSpec; onConnect: () => void; onDossier: () => void; onScan: () => void; onMine: () => void }) {
  useEffect(() => { const f = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); }; addEventListener("keydown", f); return () => removeEventListener("keydown", f); }, [onClose]);
  const c = categorize(d);
  const named = realName(d);
  const rows: [string, string | null | undefined, boolean?][] = [
    ["IP address", d.ip, true], ["MAC", d.mac, true], ["Vendor", d.vendor], ["Seen over", d.mediums.join(", ")],
    ["First seen", d.first_seen ? new Date(d.first_seen * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : null],
    ["Last seen", d.last_seen ? `${ago(d.last_seen)}${ago(d.last_seen) === "now" ? "" : " ago"}` : null],
  ];
  return (
    <aside className={`ov-panel${inline ? " inline" : ""}`} aria-label={`Details for ${deviceName(d)}`} {...ctxMenu(() => menu(d))}>
      <div className="ov-panel-head">
        <Tile icon={nodeIcon(d, c)} tone={d.owned ? "ok" : d.is_new ? "warn" : "accent"} size={40} />
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className={`ov-panel-name ${named ? "" : "mono"}`}>{named || deviceName(d)}</div>
          <div className="row" style={{ gap: 6, marginTop: 4 }}>
            <Chip sm>{catOf(c).label}</Chip>
            {d.owned && <Chip sm tone="ok" icon="shield">Mine</Chip>}
            {d.is_new && <Chip sm tone="warn">New</Chip>}
          </div>
        </div>
        <button type="button" className="iconbtn" aria-label="Close details" onClick={onClose}><Icon name="x" size={15} /></button>
      </div>
      <dl className="kv ov-kv">
        {rows.filter(([, v]) => v).map(([k, v, mono]) => <Fragment key={k}><dt>{k}</dt><dd className={mono ? "mono" : ""}>{v}</dd></Fragment>)}
      </dl>
      <div className="ov-panel-actions">
        <Btn kind="primary" sm icon="connect" onClick={onConnect} disabled={!d.ip}>Connect</Btn>
        <Btn sm icon="investigate" onClick={onDossier} disabled={!d.ip}>Dossier</Btn>
        <Btn sm icon="scan" onClick={onScan} disabled={!d.ip}>Scan ports</Btn>
        <Btn sm kind="ghost" icon="shield" onClick={onMine}>{d.owned ? "Remove Mine" : "Label as mine"}</Btn>
      </div>
    </aside>
  );
}

/** What runs in the background while the app is open: Monitor checks, scheduled re-checks, network watch. */
export function Watching({ go, mon }: { go: (p: string) => void; mon: any[] | null }) {
  const [rc, setRc] = useState<any[]>([]);
  const [watch, setWatch] = useState<any>(null);
  useEffect(() => {
    api<any[]>("/api/rechecks").then(setRc).catch(() => {});
    api("/api/watch").then(setWatch).catch(() => {});
  }, []);
  const down = (mon || []).filter((m) => m.status === "down").length;
  const rows: [string, string, string, string, Tone, string][] = [
    ["gauge", "Device checks", mon === null ? "…" : mon.length ? `${mon.length} device${mon.length === 1 ? "" : "s"}${down ? `, ${down} down` : ", all up"}` : "None set up", "monitor", down ? "bad" : mon?.length ? "ok" : "neutral", "Pings or port checks on a timer"],
    ["refresh", "Re-checks", rc.length ? `${rc.length} scheduled` : "None set up", "monitor/rechecks", rc.some((x) => x.last_changes > 0) ? "warn" : rc.length ? "ok" : "neutral", "Re-runs a scan and flags changes"],
    ["broadcast", "Network watch", watch ? (watch.settings?.enabled ? (watch.status?.running ? "On" : "Starting") : "Off") : "…", "monitor/watch", watch?.settings?.enabled ? "ok" : "neutral", "Spots new devices and spoofing"],
  ];
  return (
    <section className="card">
      <div className="card-head"><h2>Watching</h2><a href="#/monitor">Monitor</a></div>
      {rows.map(([icon, label, text, href, tone, sub]) => (
        <button key={label} type="button" className="list-row clickrow ov-row" onClick={() => go(href)}>
          <Tile icon={icon} size={30} tone={tone === "neutral" ? "neutral" : tone} />
          <span className="grow" style={{ minWidth: 0 }}><b style={{ fontWeight: 600 }}>{label}</b><span className="muted ov-watch-sub">{sub}</span></span>
          <Chip sm tone={tone}>{text}</Chip>
        </button>
      ))}
    </section>
  );
}

/** Temporary while the two Overview designs are compared: pick A or B, remembered between visits. */
export default function Overview() {
  const v = useOverview();
  const [design, setDesign] = useState<string>(() => localStorage.getItem("nt-ov-design") || "a");
  if (!v) return <Skeleton rows={4} cards={4} />;
  const pick = (d: string) => { setDesign(d); localStorage.setItem("nt-ov-design", d); };
  return (
    <>
      {design === "b" ? <OverviewB v={v} /> : <OverviewA v={v} />}
      <div className="design-switch" role="group" aria-label="Compare Overview designs">
        <span>Compare designs</span>
        <div className="seg">
          {[["a", "A · Cards"], ["b", "B · Console"]].map(([id, l]) => (
            <button key={id} type="button" className={design === id ? "on" : ""} aria-pressed={design === id} onClick={() => pick(id)}>{l}</button>
          ))}
        </div>
      </div>
    </>
  );
}
