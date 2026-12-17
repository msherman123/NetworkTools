import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ago, api, del, Device, Job, onEvent, patch, post } from "../api";
import { isPinned, pinHost, unpinHost, useQuick } from "../quick";
import { useApp } from "../App";
import { Icon } from "../icons";
import { Skeleton } from "../shell";
import { ctxMenu, MenuSpec, openMenu } from "../menu";
import { categorize, Category, CATEGORIES, catOf, nodeIcon, useMapPrefs } from "../netmap";
import { Btn, Chip, deviceName, inCidr, realName, Tile, Tone } from "../ui";
import { connectOptions, ConnectOption, openPorts, webPort } from "./Devices";
import OverviewB from "./OverviewB";

/* Overview: the network at a glance.
 * Order on the page is key information first: the health strip, then the map with what needs a look beside it,
 * then the details (risks, background checks, recent runs) in a fold that remembers whether it is open.
 * Native Windows app: map nodes, attention items and recent runs have right-click menus (see each *Menu below);
 * the health strip cells are left-click shortcuts; the header's More button is a ready-made menu-bar menu. */

export const SEV_TONE: Record<string, Tone> = { critical: "bad", high: "bad", medium: "warn", low: "neutral", info: "neutral" };

/** Everything both Overview designs show: data, actions and right-click menus. Null until the first load. */
export function useOverview() {
  useQuick(); // pins and recent connections, for the right-click menu and Quick connect
  const { go, toast, status, runTool, network, tools } = useApp();
  const [o, setO] = useState<any>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [risks, setRisks] = useState<any>(null);
  const [mon, setMon] = useState<any[] | null>(null);
  const [prefs, setPrefs] = useMapPrefs();
  const [selId, setSelId] = useState<number | null>(null);
  const [scan, setScan] = useState<{ id: string; done: number; total: number; text: string } | null>(null);
  const scanRef = useRef(scan);
  scanRef.current = scan;
  const [focus, setFocus] = useState<Category | null>(null); // a section of the map opened up, or null for the whole map

  const load = useCallback(() => {
    api("/api/overview").then(setO).catch(() => {});
    api<Device[]>("/api/devices").then(setDevices).catch(() => {});
  }, []);
  const loadRisks = useCallback(() => api("/api/risks?days=30&limit=6").then(setRisks).catch(() => setRisks({ total: 0, hosts: 0, findings: [], counts: {} })), []);
  useEffect(() => {
    load(); loadRisks();
    api<any[]>("/api/monitor").then(setMon).catch(() => setMon([]));
    return onEvent((m) => {
      // live progress of a network scan, for the Scan network button
      if (m.type === "event" && m.event?.kind === "progress") setScan((s) => (s && s.id === m.event.job_id ? { ...s, ...m.event.data } : s));
      if (m.type === "job" && m.job?.tool === "lan_discovery") {
        if (m.job.status === "running") setScan((s) => (s && s.id === m.job.id ? s : { id: m.job.id, done: 0, total: 0, text: "" }));
        else {
          if (scanRef.current?.id === m.job.id) toast(m.job.status === "done" ? m.job.summary || "Scan finished" : `Scan stopped${m.job.error ? `: ${m.job.error}` : ""}`, m.job.status === "done" ? "ok" : "bad");
          setScan((s) => (s && s.id === m.job.id ? null : s));
        }
      }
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

  // pick up a scan that was already running when the page opened, and drop one that ended while nobody listened
  useEffect(() => {
    const js: Job[] = o?.jobs || [];
    const run = js.find((j) => j.tool === "lan_discovery" && j.status === "running");
    setScan((s) => {
      if (s && js.some((j) => j.id === s.id && j.status !== "running")) return null;
      return s || (run ? { id: run.id, done: 0, total: 0, text: "" } : null);
    });
  }, [o]);

  if (!o) return null;

  const jobs: Job[] = o.jobs || [];
  const lastScan = jobs.find((j) => j.tool === "lan_discovery" && j.status === "done");
  // a scan already running when the page opened (started elsewhere, or before a reload) shows as running too
  const runningScan = jobs.find((j) => j.tool === "lan_discovery" && j.status === "running");
  const scanning = scan || (runningScan ? { id: runningScan.id, done: 0, total: 0, text: "" } : null);
  const newHere = here.filter((d) => d.is_new);
  const mineHere = here.filter((d) => d.owned).length;
  const down = (mon || []).filter((m) => m.status === "down");
  const serious = (risks?.counts?.critical || 0) + (risks?.counts?.high || 0);

  const runDiscovery = async () => {
    if (!target) { go("tools/lan_discovery"); return; }
    if (scanning) { go(`jobs/${scanning.id}`); return; }
    try {
      const j = await post<Job>("/api/jobs", { tool: "lan_discovery", params: { network: target } });
      setScan({ id: j.id, done: 0, total: 0, text: "Starting" });
    }
    catch (e: any) { toast(e.message, "bad"); }
  };
  const act = (fn: () => Promise<any>, ok: string) => fn().then(() => { toast(ok); load(); }).catch((e: any) => toast(e.message, "bad"));
  const copy = (v: string, what: string) => { navigator.clipboard.writeText(v); toast(`Copied the ${what}`); };
  const connect = (d: Device) => d.ip && go(`connect/${encodeURIComponent(d.ip)}`);
  // a port-based connect button: web pages open in the browser, the rest open Connect on the right protocol and port
  const connectOpt = (d: Device, o: ConnectOption) => {
    if (!d.ip) return;
    if (o.web) act(() => post("/api/connect", { kind: "web", host: d.ip, port: o.web!.port, scheme: o.web!.scheme }), "Opened the web page in your browser");
    else if (o.route) go(o.route);
  };
  const identify = (ds: Device[]) => {
    const ips = ds.map((d) => d.ip).filter(Boolean);
    if (!ips.length) return;
    post("/api/jobs", { tool: "identify_devices", params: { target: ips.join(", ") } })
      .then(() => toast(`Identifying ${ips.length} device${ips.length === 1 ? "" : "s"}. The map updates when it finishes.`))
      .catch((e: any) => toast(e.message, "bad"));
  };

  // right-click on a device anywhere on this page (map node, attention item): the same actions as on the Devices page
  const deviceMenu = (d: Device): MenuSpec => {
    const ip = d.ip, web = webPort(d);
    return { label: `Actions for ${deviceName(d)}`, head: deviceName(d), width: 240, items: [
      { icon: "info", label: selId === d.id ? "Hide details" : "Details", onClick: () => setSelId(selId === d.id ? null : d.id) },
      ...(connectOptions(d).length ? connectOptions(d).map((o) => ({ icon: o.icon, label: o.label, title: o.title, onClick: () => connectOpt(d, o) }))
        : [ip && { icon: "connect", label: "Connect", hint: "Double-click", onClick: () => connect(d) }]),
      ip && { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(ip)}`) },
      ip && { icon: "scan", label: "Scan ports", onClick: () => runTool("port_scan", { target: ip }) },
      ip && { icon: "pulse", label: "Ping", onClick: () => runTool("ping", { host: ip }) },
      ip && web && { icon: "external", label: `Open web UI :${web.port}`, onClick: () => act(() => post("/api/connect", { kind: "web", host: ip, port: web.port, scheme: web.scheme }), "Opened the web UI in your browser") },
      "-",
      ip && { icon: "pin", label: isPinned(ip) ? "Unpin from Quick connect" : "Pin to Quick connect", onClick: () => act(() => (isPinned(ip) ? unpinHost(ip) : pinHost(ip)), isPinned(ip) ? "Unpinned" : "Pinned to Quick connect on the Overview") },
      { icon: "shield", label: d.owned ? "Unmark as known" : "Mark as known", title: "Known devices are no longer flagged as new", onClick: () => act(() => patch(`/api/devices/${d.id}`, { owned: !d.owned }), d.owned ? "No longer marked as known" : "Marked as known") },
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
    focus && { icon: "back", label: "Back to the network map", hint: "Esc", onClick: () => setFocus(null) },
    { icon: "refresh", label: "Scan network", onClick: runDiscovery },
    "-", { heading: "Layout" },
    { label: "Radial", checked: prefs.layout === "radial", onClick: () => setPrefs({ layout: "radial" }) },
    { label: "Tiered by type", checked: prefs.layout === "tiered", onClick: () => setPrefs({ layout: "tiered" }) },
    "-", { heading: "Show" },
    { label: "All devices", checked: prefs.filter === "all", onClick: () => setPrefs({ filter: "all" }) },
    { label: "Known", checked: prefs.filter === "mine", onClick: () => setPrefs({ filter: "mine" }) },
    { label: "New", checked: prefs.filter === "new", onClick: () => setPrefs({ filter: "new" }) },
    { label: "Not known yet", checked: prefs.filter === "unlabelled", onClick: () => setPrefs({ filter: "unlabelled" }) },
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
    { icon: "pulse", label: "Ping sweep", onClick: () => (target ? runTool("ping", { host: target }, false) : go("tools/ping")) },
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
    { id: "discover", done: !!lastScan, text: "Run your first discovery", sub: "Finds everything on your network", act: runDiscovery },
    { id: "oui", done: !!status?.oui, text: "Download the vendor lists", sub: "Names the maker of each device", act: () => go("tools/mac_vendor") },
    { id: "nmap", done: !!status?.nmap, text: "Install Nmap", sub: "Deeper port and service scans", act: () => go("settings/addons") },
  ].filter((s) => !s.done);

  // composition of this network by device type
  const byCat = CATEGORIES.map((c) => ({ ...c, n: here.filter((d) => categorize(d) === c.id).length })).filter((c) => c.n > 0);
  const mediums = Object.entries(o.by_medium as Record<string, number>).sort((a, b) => b[1] - a[1]);

  const cells = [
    { icon: "devices", label: "Devices", v: here.length, sub: newHere.length ? `+${newHere.length} new` : target ? `on ${target}` : "known", tone: newHere.length ? "warn" : "", href: "devices" },
    { icon: "shield", label: "Known", v: mineHere, sub: here.length ? `${Math.round((mineHere / here.length) * 100)}% of this network` : "none yet", tone: "", href: "owned", pct: here.length ? mineHere / here.length : 0 },
    { icon: "connections", label: "Connections", v: o.connections.established, sub: `${o.connections.external ?? 0} to the internet`, tone: "", href: "connections" },
    { icon: "broadcast", label: "Listening ports", v: o.connections.listening, sub: "on this PC", tone: "", href: "connections" },
    { icon: "bell", label: "Alerts", v: o.alerts || 0, sub: o.alerts ? "unread" : "all clear", tone: o.alerts ? "warn" : "ok", href: "monitor" },
  ];
  return { scanning, focus, setFocus, connectOpt, identify, o, devices, risks, mon, prefs, setPrefs, selId, setSelId, target, pcIp, here, nearby, sel, jobs, lastScan, newHere, mineHere,
    serious, runDiscovery, act, connect, deviceMenu, canvasMenu, runMenu, toolName, moreMenu, attention, setup, byCat, mediums, cells, load,
    go, runTool, status };
}

/** The selected map node: key facts and the main actions, over the right edge of the map. */
export function DevicePanel({ d, onClose, menu, onConnect, onConnectOpt, onDossier, onScan, onMine, inline }: {
  inline?: boolean; d: Device; onClose: () => void; menu: (d: Device) => MenuSpec; onConnect: () => void; onConnectOpt?: (o: ConnectOption) => void;
  onDossier: () => void; onScan: () => void; onMine: () => void }) {
  const opts = onConnectOpt ? connectOptions(d) : [];
  const ports = openPorts(d);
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
          <div className="row" style={{ gap: 8, marginTop: 4 }}>
            <Chip sm>{catOf(c).label}</Chip>
            {d.owned && <Chip sm tone="ok" icon="shield">Known</Chip>}
            {d.is_new && <Chip sm tone="warn">New</Chip>}
          </div>
        </div>
        <button type="button" className="iconbtn" aria-label="Close details" onClick={onClose}><Icon name="x" size={16} /></button>
      </div>
      <dl className="kv ov-kv">
        {rows.filter(([, v]) => v).map(([k, v, mono]) => <Fragment key={k}><dt>{k}</dt><dd className={mono ? "mono" : ""}>{v}</dd></Fragment>)}
      </dl>
      {ports.length > 0 && (
        <div className="ov-panel-ports"><span className="muted">Open ports</span>
          <div className="sm-ports">{ports.map((p) => <span key={p.port} className="sm-port" title={p.product || p.service}>{p.port}<i>{p.service}</i></span>)}</div>
        </div>
      )}
      {d.extra?.guess?.why && <div className="sm-why" style={{ margin: "0 0 10px" }}><Icon name="info" size={12} />{d.extra.guess.why}</div>}
      {opts.length > 0 && (
        <div className="ov-panel-connect">
          {opts.map((o, i) => <Btn key={o.key} sm kind={i === 0 ? "primary" : undefined} icon={o.icon} title={o.title} onClick={() => onConnectOpt!(o)}>{o.label}</Btn>)}
        </div>
      )}
      <div className="ov-panel-actions">
        {opts.length === 0 && <Btn kind="primary" sm icon="connect" onClick={onConnect} disabled={!d.ip}>Connect</Btn>}
        {opts.length > 0 && <Btn sm kind="ghost" icon="connect" onClick={onConnect} disabled={!d.ip} title="Open Connect with this address">More…</Btn>}
        <Btn sm icon="investigate" onClick={onDossier} disabled={!d.ip}>Dossier</Btn>
        <Btn sm icon="scan" onClick={onScan} disabled={!d.ip}>Scan ports</Btn>
        <Btn sm kind="ghost" icon="shield" onClick={onMine}>{d.owned ? "Unmark as known" : "Mark as known"}</Btn>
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

/** Overview: the Console design (see OverviewB.tsx). */
export default function Overview() {
  const v = useOverview();
  if (!v) return <Skeleton rows={4} cards={4} />;
  return <OverviewB v={v} />;
}
