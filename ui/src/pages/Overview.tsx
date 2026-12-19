import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { ago, api, del, Device, Job, onEvent, patch, post } from "../api";
import { isPinned, pinHost, unpinHost, useQuick } from "../quick";
import { useApp } from "../App";
import { startJob, useRunning } from "../jobs";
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

/** A finding saved by a Host dossier run (engine table findings): what, which host, how bad, when, the evidence,
 *  why it matters and what to do. Kept until a later dossier of that host no longer finds it. */
export interface Finding {
  id: number; ip: string; host: string; fid: string; source: string; severity: string; area: string; title: string; detail: string;
  port: number | null; evidence: Record<string, any>; why: string; fix: string; job_id: string | null;
  first_seen: number; last_seen: number; resolved: number | null; reviewed: number | null;
}
export const findingText = (f: Finding) => [
  `${f.title} [${f.severity}]`, `Host: ${f.host ? `${f.host} (${f.ip})` : f.ip}${f.port ? `, port ${f.port}` : ""}`,
  f.detail && `Seen: ${f.detail}`, f.why && `Why it matters: ${f.why}`, f.fix && `Suggested fix: ${f.fix}`,
  `First found ${new Date(f.first_seen * 1000).toLocaleString()}, last seen ${new Date(f.last_seen * 1000).toLocaleString()}`,
].filter(Boolean).join("\n");

/** Everything both Overview designs show: data, actions and right-click menus. Null until the first load. */
export function useOverview() {
  useQuick(); // pins and recent connections, for the right-click menu and Quick connect
  const { go, toast, status, runTool, network, tools } = useApp();
  const [o, setO] = useState<any>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [risks, setRisks] = useState<any>(null);
  // serious findings (critical and high) saved by Host dossier runs, with their details, for Needs a look
  const [findings, setFindings] = useState<Finding[]>([]);
  // what the right rail shows instead of the panels: one saved finding, or the list of all serious ones
  const [findingSel, setFindingSel] = useState<number | "all" | null>(null);
  const [mon, setMon] = useState<any[] | null>(null);
  const [prefs, setPrefs] = useMapPrefs();
  const [selId, setSelId] = useState<number | null>(null);
  const [focus, setFocus] = useState<Category | null>(null); // a section of the map opened up, or null for the whole map

  const load = useCallback(() => {
    api("/api/overview").then(setO).catch(() => {});
    api<Device[]>("/api/devices").then(setDevices).catch(() => {});
  }, []);
  const loadRisks = useCallback(() => {
    api("/api/risks?days=30&limit=6").then(setRisks).catch(() => setRisks({ total: 0, hosts: 0, findings: [], counts: {} }));
    api<Finding[]>("/api/findings?severity=critical,high&days=30").then(setFindings).catch(() => setFindings([]));
  }, []);
  useEffect(() => {
    load(); loadRisks();
    api<any[]>("/api/monitor").then(setMon).catch(() => setMon([]));
    return onEvent((m) => {
      if (m.type === "job" || m.type === "devices_changed" || m.type === "jobs_cleared") load();
      if ((m.type === "job" && m.job?.tool === "investigate" && m.job?.status !== "running") || m.type === "findings_changed") loadRisks();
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

  // the running scan (started here, from the status bar or anywhere else), with its progress, from the app-wide job store
  const scanning = useRunning("lan_discovery");
  const identifying = useRunning("identify_devices");

  if (!o) return null;

  const jobs: Job[] = o.jobs || [];
  const lastScan = jobs.find((j) => j.tool === "lan_discovery" && j.status === "done");
  const newHere = here.filter((d) => d.is_new);
  const mineHere = here.filter((d) => d.owned).length;
  const down = (mon || []).filter((m) => m.status === "down");
  const serious = findings.length;
  // the device panel and the finding panel share the right rail: opening one closes the other
  const pickDevice = (id: number | null) => { setSelId(id); if (id != null) setFindingSel(null); };
  const pickFinding = (f: number | "all" | null) => { setFindingSel(f); if (f != null) setSelId(null); };
  const findingMenu = (f: Finding): MenuSpec => ({ label: `${f.title} options`, head: f.title, items: [
    { icon: "info", label: "Show details", onClick: () => pickFinding(f.id) },
    ...(f.job_id ? [{ icon: "investigate", label: "Open the dossier it came from", onClick: () => go(`investigate/job:${f.job_id}`) }] : []),
    { icon: "refresh", label: `Run Host dossier on ${f.ip} again`, onClick: () => runDossier(f.ip) },
    "-",
    { icon: "check", label: f.reviewed ? "Mark as not reviewed" : "Mark as reviewed", hint: "Leaves Needs a look", onClick: () => reviewFinding(f, !f.reviewed) },
    { icon: "copy", label: "Copy finding", onClick: () => copy(findingText(f), "finding") },
    { icon: "copy", label: "Copy address", onClick: () => copy(f.ip, "address") },
  ] });
  const reviewFinding = (f: Finding, reviewed: boolean) => post(`/api/findings/${f.id}/reviewed`, { reviewed })
    .then(() => { toast(reviewed ? "Marked as reviewed. It no longer shows in Needs a look." : "Back in Needs a look"); loadRisks(); })
    .catch((e: any) => toast(e.message, "bad"));
  const runDossier = (ip: string) => startJob("investigate", { target: ip }, { announce: true }).catch((e: any) => toast(e.message, "bad"));

  const runDiscovery = async () => {
    if (!target) { go("tools/lan_discovery"); return; }
    if (scanning) { go(`jobs/${scanning.job.id}`); return; }
    try { await startJob("lan_discovery", { network: target }); }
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
    return startJob("identify_devices", { target: ips.join(", ") })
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

  // what needs a look, most important first. Only things that need action: running without admin rights is a standing
  // condition, not an issue, so it is not listed here (Settings shows it, and the pages it limits say so).
  // Each row says how many things it stands for (n), so the count on the header matches the list.
  const FIND_ROWS = findings.length > 4 ? 3 : 4;
  const attention: { key: string; icon: string; tone: Tone; t: string; s: string; b?: string; act?: () => void; device?: Device; finding?: Finding; n?: number }[] = [
    ...findings.slice(0, FIND_ROWS).map((f) => ({ key: `f${f.id}`, icon: "shield", tone: SEV_TONE[f.severity], t: f.title,
      s: `${f.severity === "critical" ? "Critical" : "High"} · ${f.host ? `${f.host} (${f.ip})` : f.ip} · ${ago(f.last_seen)}${ago(f.last_seen) === "now" ? "" : " ago"}`,
      act: () => pickFinding(f.id), finding: f })),
    ...(findings.length > FIND_ROWS ? [{ key: "fmore", icon: "shield", tone: "bad" as Tone, t: `${findings.length - FIND_ROWS} more serious finding${findings.length - FIND_ROWS === 1 ? "" : "s"}`,
      s: "Critical or high, from Host dossier", act: () => pickFinding("all"), n: findings.length - FIND_ROWS }] : []),
    ...down.slice(0, 3).map((m) => ({ key: `down${m.id}`, icon: "gauge", tone: "bad" as Tone, t: `${m.name || m.host} is down`, s: `Device check · ${m.host}`, b: "Open", act: () => go("monitor") })),
    ...newHere.slice(0, 4).map((d) => ({ key: `new${d.id}`, icon: nodeIcon(d, categorize(d)), tone: "warn" as Tone, t: realName(d) || d.ip || deviceName(d),
      s: `${[realName(d) ? d.ip : null, d.vendor].filter(Boolean).join(" · ")} · joined ${ago(d.first_seen)} ago`, device: d })),
    ...(newHere.length > 4 ? [{ key: "newmore", icon: "devices", tone: "warn" as Tone, t: `${newHere.length - 4} more new devices`, s: "Joined in the last hour", b: "Review", act: () => go("devices"), n: newHere.length - 4 }] : []),
    ...(o.alerts ? [{ key: "alerts", icon: "bell", tone: "warn" as Tone, t: `${o.alerts} unread alert${o.alerts === 1 ? "" : "s"}`, s: "From Monitor and Network watch", b: "Open", act: () => go("monitor"), n: o.alerts }] : []),
  ];
  const attentionCount = attention.reduce((sum, a) => sum + (a.n ?? 1), 0);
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
  return { scanning, identifying, focus, setFocus, connectOpt, identify, o, devices, risks, mon, prefs, setPrefs, selId, setSelId, target, pcIp, here, nearby, sel, jobs, lastScan, newHere, mineHere,
    serious, runDiscovery, act, connect, deviceMenu, canvasMenu, runMenu, toolName, moreMenu, attention, attentionCount, setup, byCat, mediums, cells, load,
    go, runTool, status, findings, findingSel, pickFinding, pickDevice, findingMenu, reviewFinding, runDossier };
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

const fullDate = (ts: number) => new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const SOURCE_LABEL: Record<string, string> = { investigate: "Host dossier" };

/** One saved finding in the right rail: what was found, on which host, how bad, when, the evidence, why it matters and
 *  the suggested fix, all from the saved record (no new run). Opening the dossier it came from shows the full report;
 *  running the dossier again is the secondary action. Right-click for the same actions. Esc closes. */
export function FindingPanel({ f, count, onClose, onAll, onHost, onOpenRun, onRerun, onReview, menu }: {
  f: Finding; count: number; onClose: () => void; onAll?: () => void; onHost?: () => void; onOpenRun?: () => void; onRerun: () => void;
  onReview: () => void; menu: (f: Finding) => MenuSpec }) {
  useEffect(() => { const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); }; addEventListener("keydown", k); return () => removeEventListener("keydown", k); }, [onClose]);
  const ev = f.evidence || {};
  const seen: [string, any][] = ([["Seen", ev.seen || f.detail], ["Port", f.port ? `${f.port}${ev.service ? ` (${ev.service})` : ""}` : null],
    ["Vendor", ev.vendor], ["System", ev.os], ["MAC", ev.mac]] as [string, any][]).filter(([, v]) => v);
  return (
    <aside className="ov-panel inline fd-panel" aria-label={`Finding: ${f.title}`} {...ctxMenu(() => menu(f))}>
      {onAll && count > 1 && <button type="button" className="linkbtn fd-back" onClick={onAll}><Icon name="back" size={12} />All {count} serious findings</button>}
      <div className="ov-panel-head">
        <Tile icon="shield" tone={SEV_TONE[f.severity]} size={40} />
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="ov-panel-name fd-title">{f.title}</div>
          <div className="row wrap" style={{ gap: 6, marginTop: 4 }}>
            <Chip sm tone={SEV_TONE[f.severity]}>{f.severity}</Chip>
            {f.area && <Chip sm>{f.area}</Chip>}
            {f.reviewed && <Chip sm tone="ok" icon="check">Reviewed</Chip>}
            {f.resolved && <Chip sm tone="ok">No longer found</Chip>}
          </div>
        </div>
        <button type="button" className="iconbtn" aria-label="Close finding" onClick={onClose}><Icon name="x" size={16} /></button>
      </div>
      <dl className="kv ov-kv">
        <dt>Host</dt><dd>{onHost ? <button type="button" className="linkbtn" onClick={onHost} title="Select it on the map">{f.host || f.ip}</button> : (f.host || f.ip)}{f.host && <span className="mono muted"> {f.ip}</span>}</dd>
        <dt>Found by</dt><dd>{SOURCE_LABEL[f.source] || f.source}</dd>
        <dt>First found</dt><dd>{fullDate(f.first_seen)}</dd>
        {f.last_seen !== f.first_seen && <><dt>Last seen</dt><dd>{fullDate(f.last_seen)}</dd></>}
      </dl>
      {seen.length > 0 && <div className="fd-sec"><h3>Evidence</h3>
        <dl className="kv ov-kv">{seen.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd className={k === "MAC" ? "mono" : ""}>{v}</dd></Fragment>)}</dl>
        {ev.note && <div className="muted fd-note">{ev.note}</div>}</div>}
      {seen.length === 0 && ev.note && <div className="fd-sec"><h3>Evidence</h3><div className="muted fd-note">{ev.note}</div></div>}
      {f.why && <div className="fd-sec"><h3>Why it matters</h3><p>{f.why}</p></div>}
      {f.fix && <div className="fd-sec"><h3>Suggested fix</h3><p>{f.fix}</p></div>}
      <div className="ov-panel-actions">
        {onOpenRun && <Btn sm kind="primary" icon="investigate" onClick={onOpenRun} title="Open the saved report from the run that found this">Open full report</Btn>}
        <Btn sm kind={onOpenRun ? undefined : "primary"} icon="check" onClick={onReview} title={f.reviewed ? "Show it in Needs a look again" : "Hide it from Needs a look; it stays saved"}>{f.reviewed ? "Not reviewed" : "Mark as reviewed"}</Btn>
        <Btn sm kind="ghost" icon="refresh" onClick={onRerun} title="Run a new Host dossier on this host to check whether it is fixed">Check again</Btn>
      </div>
    </aside>
  );
}

/** Every serious finding, in the right rail, from "N more serious findings". Click one for its details. */
export function FindingList({ items, onPick, onClose, menu }: { items: Finding[]; onPick: (id: number) => void; onClose: () => void; menu: (f: Finding) => MenuSpec }) {
  useEffect(() => { const k = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); }; addEventListener("keydown", k); return () => removeEventListener("keydown", k); }, [onClose]);
  return (
    <aside className="ov-panel inline fd-panel" aria-label="Serious findings">
      <div className="ov-panel-head">
        <Tile icon="shield" tone="bad" size={40} />
        <div style={{ minWidth: 0, flex: 1 }}><div className="ov-panel-name">{items.length} serious finding{items.length === 1 ? "" : "s"}</div>
          <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Critical or high, from Host dossier, last 30 days</div></div>
        <button type="button" className="iconbtn" aria-label="Close" onClick={onClose}><Icon name="x" size={16} /></button>
      </div>
      <div className="ovb-att">
        {items.map((f) => (
          <button key={f.id} type="button" className={`ovb-att-row tone-${SEV_TONE[f.severity]}`} onClick={() => onPick(f.id)} {...ctxMenu(() => menu(f))}>
            <span className={`ovb-att-bar ${SEV_TONE[f.severity]}`} />
            <span className="grow" style={{ minWidth: 0 }}>
              <span className="ov-att-t" style={{ display: "block" }}>{f.title}</span>
              <span className="ov-att-s" style={{ display: "block" }}>{f.severity} · {f.host ? `${f.host} (${f.ip})` : f.ip}</span>
            </span>
            <Icon name="chev" size={13} />
          </button>
        ))}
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
