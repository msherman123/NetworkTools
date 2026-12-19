import { useCallback, useEffect, useRef, useState } from "react";
import { ago, api, Job, onEvent, post, restartAdminNote } from "./api";
import { load, useApp } from "./App";
import { Icon } from "./icons";
import { Btn, useDialog } from "./ui";
import { ConfirmDialog } from "./manage";
import { statusChip } from "./jobview";
import { THEMES } from "./theme";
import { ctxMenu, MenuEntry } from "./menu";
import { Live, liveMenu, pctOf, startJob, useLiveJobs } from "./jobs";
import { backClosesDetail, closeTopLayer, goBack, goBackTo, startOverHere, usePageHistory, useLayers } from "./nav";

/** Starred tools: shown at the top of the sidebar and in Ctrl+K. */
export function useFavorites() {
  const [ids, setIds] = useState<string[]>(() => load("nt-fav-tools", []));
  useEffect(() => { localStorage.setItem("nt-fav-tools", JSON.stringify(ids)); }, [ids]);
  const toggle = useCallback((id: string) => setIds((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id])), []);
  return { ids, has: (id: string) => ids.includes(id), toggle };
}

/** Tools opened most recently, newest first. */
export const recentTools = (): string[] => load("nt-recent-tools", []);
export function noteRecentTool(id: string) {
  localStorage.setItem("nt-recent-tools", JSON.stringify([id, ...recentTools().filter((x) => x !== id)].slice(0, 6)));
}

export interface NetOption { value: string; label: string }

/** The network tools use as their default target, chosen once in the top bar (like Grafana's data source picker). */
export function useActiveNetwork(status: any) {
  const [saved, setSaved] = useState<NetOption[]>([]);
  const [value, setValue] = useState<string>(() => localStorage.getItem("nt-active-net") || "");
  const loadNets = useCallback(() => {
    api("/api/networks").then((d) => setSaved(d.networks.filter((n: any) => n.kind === "subnet")
      .map((n: any) => ({ value: n.value, label: n.label || "Saved network" })))).catch(() => {});
  }, []);
  useEffect(() => { loadNets(); return onEvent((m) => { if (m.type === "hello" || m.type === "networks_changed") loadNets(); }); }, [loadNets]);
  const pc: NetOption[] = (status?.interfaces || []).filter((i: any) => i.subnet && !String(i.ip).startsWith("127."))
    .map((i: any) => ({ value: i.subnet, label: `This PC · ${i.name}` }));
  const options = [...saved, ...pc.filter((p) => !saved.some((s) => s.value === p.value))];
  // until you pick one, the default is the network this PC is on (not the first saved one)
  const active = options.find((o) => o.value === value) ? value : pc[0]?.value || options[0]?.value || "";
  const set = (v: string) => { setValue(v); localStorage.setItem("nt-active-net", v); };
  return { value: active, options, set, reload: loadNets };
}

export interface Crumb { label: string; href?: string; onClick?: () => void }

/** Light bar above every page, laid out like a Windows 11 title bar: a back trail (only when you are below a page),
 * search in the middle, then the active network, activity and theme. Engine state and rights live in the status bar.
 * Native app: this becomes the custom title bar (Mica), with the window controls after the theme button. */
/** Back, at the top left: closes the open detail, or returns to the previous screen (even another tool).
 *  Right-click lists the screens you came through, to jump back several at once. */
function BackNav({ crumbs }: { crumbs: Crumb[] }) {
  const steps = usePageHistory();
  const layers = useLayers();
  const prev = steps.length > 1 ? steps[steps.length - 2] : null;
  const detail = layers.length > 0 && backClosesDetail();
  const target = detail ? crumbs[crumbs.length - 2]?.label : prev ? prev.label || "the previous screen" : null;
  const tip = target ? `Back to ${target} (Alt+Left)` : "Nothing to go back to yet. Opening a tool or page from inside another adds a step; the left pane starts over.";
  const earlier = steps.slice(0, -1).map((s, i) => ({ s, i })).reverse().slice(0, 12);
  return (
    <button type="button" className="iconbtn backnav" disabled={!target} aria-label={target ? `Back to ${target}` : "Back"} title={tip}
      onClick={() => goBack()}
      {...ctxMenu(() => ({ label: "Back options", head: "Go back to", width: 260, items: [
        ...(layers.length ? [{ icon: "x", label: `Close ${layers[layers.length - 1].label}`, hint: "Esc", onClick: () => closeTopLayer() }, "-" as const] : []),
        ...earlier.map(({ s, i }) => ({ icon: "back", label: s.label || s.hash.replace(/^#\//, ""), onClick: () => goBackTo(i) })),
        "-",
        { icon: "refresh", label: "Start over from this page", title: "Forget the screens before this one, like clicking it in the left pane", disabled: steps.length < 2,
          onClick: startOverHere },
      ] }))}>
      <Icon name="back" size={16} />
    </button>
  );
}

export function Topbar({ crumbs, running, alerts }: { crumbs: Crumb[]; running: number; alerts: number }) {
  const { network, openShortcuts, openPalette, go } = useApp();
  const [open, setOpen] = useState(false);
  return (
    <header className="topbar">
      <div className="topbar-left">
      <BackNav crumbs={crumbs} />
      {/* the big page title already names the page, so a one-step trail is left out */}
      <nav className="crumbs" aria-label="Breadcrumb" hidden={crumbs.length < 2}>
        {crumbs.map((c, i) => (
          <span key={i} className="crumb">
            {i > 0 && <span className="sep" aria-hidden="true">/</span>}
            {c.href && i < crumbs.length - 1
              ? <a href={c.href} title={c.onClick ? `Back to ${c.label}` : undefined}
                  onClick={(e) => { if (c.onClick && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0) { e.preventDefault(); c.onClick(); } }}>{c.label}</a>
              : <span aria-current={i === crumbs.length - 1 ? "page" : undefined}>{c.label}</span>}
          </span>
        ))}
      </nav>
      </div>
      <button type="button" className="cmdk" onClick={() => openPalette("")} title="Search or run a tool (Ctrl+K)" aria-label="Search or run a tool">
        <Icon name="search" size={16} /><span className="lbl">Search devices, tools or an address</span><span className="kbd">Ctrl K</span>
      </button>
      <div className="topbar-right">
        <label className="netpick" title="The network tools use by default">
          <Icon name="lan" size={15} />
          {network.options.length ? (
            <span className="netpick-text" aria-hidden="true">
              <span className="mono">{network.value}</span>
              <span className="netpick-lbl"> · {network.options.find((o) => o.value === network.value)?.label}</span>
              <Icon name="down" size={14} />
            </span>
          ) : null}
          {network.options.length ? (
            <select value={network.value} onChange={(e) => { if (e.target.value === "__manage") go("settings/networks"); else network.set(e.target.value); }} aria-label="Active network">
              {network.options.map((o) => <option key={o.value} value={o.value}>{o.value} · {o.label}</option>)}
              <option value="__manage">Manage networks…</option>
            </select>
          ) : <a href="#/owned">Add a network</a>}
        </label>
        <div className="activity-wrap">
          <button type="button" className={`iconbtn bell ${open ? "on" : ""}`} aria-label="Activity" aria-expanded={open} onClick={() => setOpen(!open)}
            title={running ? `${running} running` : "Activity"}
            {...ctxMenu(() => ({ label: "Activity options", width: 230, items: [
              { icon: "bell", label: open ? "Close activity" : "Show activity", onClick: () => setOpen(!open) },
              { icon: "check", label: "Clear notifications", title: "Hides the alerts and runs listed in the bell. Nothing is deleted.", onClick: clearBell },
              "-",
              { icon: "jobs", label: "Open Run history", onClick: () => go("jobs") },
              { icon: "gauge", label: "Open Monitor alerts", onClick: () => go("monitor/alerts") },
            ] }))}>
            <Icon name="bell" size={16} />
            {running + alerts > 0 && <span className={`badge ${alerts ? "warn" : ""}`}>{running + alerts}</span>}
          </button>
          {open && <Activity onClose={() => setOpen(false)} />}
        </div>
        <ThemeMenu />
        <button type="button" className="iconbtn" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)" onClick={openShortcuts}><Icon name="keyboard" size={16} /></button>
      </div>
    </header>
  );
}

const agoText = (ts: number | null | undefined) => { const a = ago(ts); return a === "now" ? "just now" : a === "—" ? "never" : /\d+ (min|h)$/.test(a) ? `${a} ago` : a; };
const fullDate = (ts: number | null | undefined) => (ts ? new Date(ts * 1000).toLocaleString() : "");

/** 28 px bar along the bottom, like VS Code or Wireshark. Left: engine, rights, active network and interface.
 * Right: devices, runs in progress (click for progress and Stop), unread alerts, and the last discovery.
 * Every item is a left-click shortcut; right-click menus hold the rest (they map onto native context menus). */
export function StatusBar({ running, alerts, devices, fresh, jobs }: { running: number; alerts: number; devices: number; fresh: number; jobs: Job[] }) {
  const { status, network, go, runTool, toast, tools } = useApp();
  const [runsOpen, setRunsOpen] = useState(false);
  const [admin, setAdmin] = useState(false);
  const iface = (status?.interfaces || []).find((i: any) => i.subnet === network.value)
    || (status?.interfaces || []).find((i: any) => i.ip && !String(i.ip).startsWith("127.")) || status?.interfaces?.[0];
  const netLabel = network.options.find((o) => o.value === network.value)?.label;
  const lastScan = jobs.find((j) => j.tool === "lan_discovery" && j.status === "done");
  const liveJobs = useLiveJobs();
  const scanJob = liveJobs.find((j) => j.job.tool === "lan_discovery");
  const scanning = !!scanJob || jobs.some((j) => j.tool === "lan_discovery" && (j.running || j.status === "running"));
  const scanPct = pctOf(scanJob?.progress);
  const canElevate = status && !status.admin && /windows/i.test(status.platform || "");
  const scan = () => (network.value ? startJob("lan_discovery", { network: network.value }, { announce: true }).catch((e) => toast(e.message, "bad"))
    : runTool("lan_discovery", {}));
  const nameOf = (id: string) => tools.find((t) => t.id === id)?.name || id;
  // the desktop app's tray menu ("Scan network") reaches the page as an nt-shell event
  useEffect(() => {
    const on = (e: Event) => { if ((e as CustomEvent).detail === "scan" && !scanning) scan(); };
    window.addEventListener("nt-shell", on);
    return () => window.removeEventListener("nt-shell", on);
  });
  // the live store answers at once; the overview count covers the moment before it has loaded
  const nRunning = liveJobs.length || running;
  const one: Live | undefined = liveJobs.length === 1 ? liveJobs[0] : undefined;
  const withPct = liveJobs.filter((l) => pctOf(l.progress) !== null);
  const avgPct = withPct.length ? Math.round(withPct.reduce((a, l) => a + pctOf(l.progress)!, 0) / withPct.length) : null;
  // a short highlight when a new run appears, so the eye finds where its progress lives
  const [flash, setFlash] = useState(false);
  const newest = liveJobs[0]?.job.id;
  const seen = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (newest && seen.current !== undefined && newest !== seen.current) { setFlash(true); const t = setTimeout(() => setFlash(false), 1600); seen.current = newest; return () => clearTimeout(t); }
    seen.current = newest || "";
  }, [newest]);
  const copy = (text: string, what: string) => { navigator.clipboard?.writeText(text).then(() => toast(`${what} copied`)).catch(() => {}); };
  return (
    <footer className="statusbar" role="contentinfo" aria-label="Status">
      <button type="button" className="sb-item" onClick={() => go("settings/addons")}
        title={status ? `Engine running · version ${status.version} · ${status.platform}` : "Waiting for the engine to answer"}
        {...ctxMenu(() => ({ label: "Engine", head: status ? `NetworkTools ${status.version}` : "Engine", items: [
          { icon: "settings", label: "Open This PC settings", onClick: () => go("settings/addons") },
          { icon: "copy", label: "Copy version", disabled: !status, onClick: () => copy(`NetworkTools ${status.version} · ${status.platform}`, "Version") },
        ] }))}>
        <span className={`led ${status ? "ok" : "warn"}`} />{status ? "Engine running" : "Connecting…"}
      </button>
      {status && (
        <button type="button" className={`sb-item ${status.admin ? "" : "sb-warn"}`} onClick={() => (canElevate ? setAdmin(true) : go("settings/addons"))}
          title={status.admin ? "Running as administrator: every tool has full rights"
            : "Running as a standard user: some process details, SYN scans, packet capture and clean-up need admin rights. Click to restart as administrator."}
          {...ctxMenu(() => ({ label: "Rights", items: [
            { icon: "lock", label: "Restart as administrator", disabled: !canElevate, onClick: () => setAdmin(true) },
            { icon: "settings", label: "Open This PC settings", onClick: () => go("settings/addons") },
          ] }))}>
          <Icon name={status.admin ? "shield" : "lock"} size={13} />{status.admin ? "Administrator" : "Standard user"}
        </button>
      )}
      {network.value && (
        <button type="button" className="sb-item" onClick={() => go("settings/networks")} title={`Active network: ${network.value}${netLabel ? ` · ${netLabel}` : ""}${iface ? `\nInterface: ${iface.name} · ${iface.ip}` : ""}\nRight-click to switch`}
          {...ctxMenu(() => ({ label: "Active network", width: 260, items: [
            { heading: "Active network" },
            ...network.options.map((o) => ({ label: `${o.value} · ${o.label}`, checked: o.value === network.value, onClick: () => network.set(o.value) })),
            "-",
            { icon: "copy", label: "Copy network", onClick: () => copy(network.value, "Network") },
            ...(iface?.ip ? [{ icon: "copy", label: `Copy this PC's address (${iface.ip})`, onClick: () => copy(iface.ip, "Address") }] : []),
            { icon: "shield", label: "Manage networks", onClick: () => go("settings/networks") },
          ] }))}>
          <Icon name="lan" size={13} /><span className="mono">{network.value}</span>
          {iface && <span className="sb-dim">{iface.name}{iface.ip ? ` · ${iface.ip}` : ""}</span>}
        </button>
      )}

      <span className="sb-spacer" />

      <button type="button" className="sb-item" onClick={() => go("devices")} title={fresh ? `${devices} devices, ${fresh} new since you last looked` : `${devices} devices found`}
        {...ctxMenu(() => ({ label: "Devices", items: [
          { icon: "devices", label: "Open Devices", onClick: () => go("devices") },
          { icon: "refresh", label: "Scan network now", disabled: scanning, onClick: scan },
        ] }))}>
        <Icon name="devices" size={13} />{devices} device{devices === 1 ? "" : "s"}{fresh > 0 && <span className="sb-new">{fresh} new</span>}
      </button>
      <div className="sb-wrap">
        <button type="button" className={`sb-item sb-runs ${nRunning ? "sb-busy" : ""} ${flash ? "sb-flash" : ""}`} aria-expanded={runsOpen} onClick={() => setRunsOpen(!runsOpen)}
          aria-live="polite"
          title={nRunning ? `${liveJobs.map((l) => `${nameOf(l.job.tool)}${pctOf(l.progress) !== null ? ` ${pctOf(l.progress)}%` : ""}${l.progress?.text ? ` · ${l.progress.text}` : ""}`).join("\n") || `${nRunning} running`}\nClick for progress, Stop and Cancel`
            : "Nothing running. Click for recent runs."}
          {...ctxMenu(() => ({ label: "Runs", items: [
            ...(one ? [...liveMenu(one, nameOf(one.job.tool), tools.find((t) => t.id === one.job.tool)?.stoppable), "-" as const] : []),
            { icon: "jobs", label: nRunning ? "Show runs in progress" : "Show recent runs", onClick: () => setRunsOpen(true) },
            { icon: "jobs", label: "Open Run history", onClick: () => go("jobs") },
          ] }))}>
          {nRunning ? <span className="spinner" aria-hidden="true" /> : <Icon name="play" size={12} />}
          {!nRunning ? "Nothing running"
            : one ? <><span className="sb-runname">{nameOf(one.job.tool)}</span>{pctOf(one.progress) !== null ? <b className="sb-pct">{pctOf(one.progress)}%</b> : <span className="sb-dim">running</span>}</>
            : <>{nRunning} running{avgPct !== null && <b className="sb-pct">{avgPct}%</b>}</>}
          {nRunning > 0 && <span className={`sb-bar ${(one ? pctOf(one.progress) : avgPct) === null ? "indet" : ""}`} aria-hidden="true">
            <span style={{ width: `${(one ? pctOf(one.progress) : avgPct) ?? 30}%` }} /></span>}
        </button>
        {runsOpen && <RunsPopover onClose={() => setRunsOpen(false)} />}
      </div>
      {alerts > 0 && (
        <button type="button" className="sb-item sb-warn" onClick={() => go("monitor/alerts")} title="Unread alerts from Monitor and Network watch"
          {...ctxMenu(() => ({ label: "Alerts", items: [
            { icon: "gauge", label: "Open Monitor alerts", onClick: () => go("monitor/alerts") },
            { icon: "check", label: "Mark all as read", onClick: clearBell },
          ] }))}>
          <Icon name="bell" size={13} />{alerts} alert{alerts === 1 ? "" : "s"}
        </button>
      )}
      <button type="button" className="sb-item" onClick={() => (lastScan ? go(`jobs/${lastScan.id}`) : scan())}
        title={scanning ? "Discovery is running" : lastScan ? `Last discovery ${fullDate(lastScan.finished || lastScan.started)}. Click for its results.` : "No discovery yet. Click to scan the active network."}
        {...ctxMenu(() => ({ label: "Discovery", items: [
          { icon: "refresh", label: "Scan network now", disabled: scanning, onClick: scan },
          { icon: "jobs", label: "Open last discovery", disabled: !lastScan, onClick: () => lastScan && go(`jobs/${lastScan.id}`) },
        ] }))}>
        <Icon name="discover" size={13} />{scanning ? `Scanning…${scanPct !== null ? ` ${scanPct}%` : ""}` : `Last scan ${agoText(lastScan ? lastScan.finished || lastScan.started : null)}`}
      </button>
      {admin && (
        <ConfirmDialog title="Restart as administrator?" confirm="Restart" danger={false} onClose={() => setAdmin(false)}
          onConfirm={async () => { const r = await post<any>("/api/restart-admin", {}); toast(r.message); }}>
          <span className="muted">{restartAdminNote()}</span>
        </ConfirmDialog>
      )}
    </footer>
  );
}

const progressText = (p: { done: number; total: number; text: string } | null | undefined) =>
  !p ? "Working…" : [pctOf(p) !== null ? `${pctOf(p)}%` : "", p.total ? `${p.done} of ${p.total}` : "", p.text].filter(Boolean).join(" · ");

/** What is running now, with progress text, Stop and Cancel; recent runs when nothing is. Opens from the status bar. */
function RunsPopover({ onClose }: { onClose: () => void }) {
  const { tools } = useApp();
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const loadAll = useCallback(() => { api<Job[]>("/api/jobs").then(setJobs).catch(() => setJobs([])); }, []);
  useEffect(() => { loadAll(); return onEvent((m) => { if (m.type === "job" || m.type === "jobs_cleared") loadAll(); }); }, [loadAll]);
  useEffect(() => {
    const f = (e: MouseEvent) => { if (ref.current && !ref.current.parentElement!.contains(e.target as Node) && !(e.target as HTMLElement).closest?.(".ctxmenu")) onClose(); };
    const k = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.querySelector(".ctxmenu")) onClose(); };
    addEventListener("mousedown", f); addEventListener("keydown", k);
    return () => { removeEventListener("mousedown", f); removeEventListener("keydown", k); };
  }, [onClose]);
  const tool = (id: string) => tools.find((t) => t.id === id);
  const progressOf = new Map(useLiveJobs().map((l) => [l.job.id, l.progress]));
  const live = (jobs || []).filter((j) => j.running || j.status === "running");
  const list = live.length ? live : (jobs || []).slice(0, 5);
  return (
    <div className="popover runs" ref={ref} role="dialog" aria-label="Runs">
      <div className="pop-head">{live.length ? <>Running <span className="muted">{live.length}</span></> : "Recent runs"}<a href="#/jobs" onClick={onClose}>Run history</a></div>
      {jobs === null && <div className="skeleton-list"><span className="skel" /><span className="skel" /></div>}
      {jobs && list.length === 0 && <div className="muted pop-empty">No runs yet.</div>}
      {list.map((j) => {
        const on = j.running || j.status === "running";
        return (
          <div key={j.id} className="act-row">
            <a className="grow" href={`#/jobs/${j.id}`} onClick={onClose}><b>{tool(j.tool)?.name || j.tool}</b>
              <small className="ellipsis">{on ? progressText(progressOf.get(j.id)) : j.summary || j.error} · {agoText(j.started)}</small>
              {on && <span className={`run-bar ${pctOf(progressOf.get(j.id)) === null ? "indet" : ""}`} aria-hidden="true"><span style={{ width: `${pctOf(progressOf.get(j.id)) ?? 30}%` }} /></span>}</a>
            {on ? <span className="row" style={{ gap: 4 }}>
              {tool(j.tool)?.stoppable && <Btn sm icon="stop" onClick={() => post(`/api/jobs/${j.id}/stop`, {}).catch(() => {})} title="Finish now and keep the results">Stop</Btn>}
              <Btn sm kind="ghost" icon="x" onClick={() => post(`/api/jobs/${j.id}/cancel`, {}).catch(() => {})} title="Abandon this run">Cancel</Btn>
            </span> : statusChip(j.status, j.running)}
          </div>
        );
      })}
    </div>
  );
}

const BELL_CLEARED = "nt-bell-cleared";
/** Hide what the bell lists now and mark alerts as read (bell Clear button and its right-click menu). */
function clearBell() {
  localStorage.setItem("nt-bell-cleared", String(Date.now() / 1000));
  dispatchEvent(new Event(BELL_CLEARED));
  post("/api/alerts/seen", {}).catch(() => {});
}

/** The activity center: runs in progress, recent results, and new alerts, each linking to its details. */
function Activity({ onClose }: { onClose: () => void }) {
  const { tools, runTool } = useApp();
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const ref = useRef<HTMLDivElement>(null);
  // Clearing only hides what the bell lists (and marks alerts as read): Run history and Monitor > Alerts keep everything.
  const [cleared, setCleared] = useState<number>(() => Number(localStorage.getItem("nt-bell-cleared")) || 0);
  const loadAll = useCallback(() => {
    api<Job[]>("/api/jobs").then(setJobs).catch(() => setJobs([]));
    api("/api/alerts").then((r) => setAlerts(r.alerts.slice(0, 5))).catch(() => {});
  }, []);
  useEffect(() => { loadAll(); return onEvent((m) => { if (m.type === "job" || m.type === "alert" || m.type === "jobs_cleared") loadAll(); }); }, [loadAll]);
  useEffect(() => {
    const f = (e: MouseEvent) => { if (ref.current && !ref.current.parentElement!.contains(e.target as Node) && !(e.target as HTMLElement).closest?.(".ctxmenu")) onClose(); };
    const k = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.querySelector(".ctxmenu")) onClose(); };
    addEventListener("mousedown", f); addEventListener("keydown", k);
    return () => { removeEventListener("mousedown", f); removeEventListener("keydown", k); };
  }, [onClose]);
  const name = (id: string) => tools.find((t) => t.id === id)?.name || id;
  const live = (jobs || []).filter((j) => j.running || j.status === "running");
  const done = (jobs || []).filter((j) => !(j.running || j.status === "running") && (j.finished || j.started) > cleared).slice(0, 6);
  const shownAlerts = alerts.filter((a) => a.ts > cleared);
  useEffect(() => {
    const f = () => setCleared(Number(localStorage.getItem("nt-bell-cleared")) || 0);
    addEventListener(BELL_CLEARED, f); return () => removeEventListener(BELL_CLEARED, f);
  }, []);
  const clear = clearBell;
  const target = (j: Job) => String(Object.values(j.params || {}).find((v) => typeof v === "string" && v) || "");
  const row = (j: Job) => (
    <a key={j.id} className="act-row" href={`#/jobs/${j.id}`} onClick={onClose}
      {...ctxMenu(() => ({ label: `${name(j.tool)} run options`, head: name(j.tool), width: 240, items: [
        { icon: "jobs", label: "Open in Run history", onClick: () => { onClose(); location.hash = `#/jobs/${j.id}`; } },
        { icon: "edit", label: "Open tool with these settings", onClick: () => { onClose(); runTool(j.tool, j.params || {}, false); } },
        { icon: "play", label: "Run again", disabled: j.running || j.status === "running", onClick: () => { onClose(); runTool(j.tool, j.params || {}); } },
      ] }))}>
      <span className="grow"><b>{name(j.tool)}</b>{target(j) && <span className="mono muted"> {target(j)}</span>}
        <small className="ellipsis">{j.summary || j.error || "Working…"} · {ago(j.started)}</small></span>
      {statusChip(j.status, j.running)}
    </a>
  );
  return (
    <div className="popover activity" ref={ref} role="dialog" aria-label="Activity">
      {jobs === null && <div className="skeleton-list"><span className="skel" /><span className="skel" /><span className="skel" /></div>}
      {jobs && <>
        <div className="pop-head">Running <span className="muted">{live.length}</span></div>
        {live.length === 0 && <div className="muted pop-empty">Nothing running.</div>}
        {live.map(row)}
        {shownAlerts.length > 0 && <>
          <div className="pop-head">Alerts <a href="#/monitor/alerts" onClick={onClose}>See all</a></div>
          {shownAlerts.map((a) => (
            <a key={a.id} className="act-row" href="#/monitor/alerts" onClick={onClose}
              {...ctxMenu(() => ({ label: "Alert options", head: a.title, width: 240, items: [
                { icon: "gauge", label: "Open Monitor alerts", onClick: () => { onClose(); location.hash = "#/monitor/alerts"; } },
                { icon: "check", label: "Clear notifications", onClick: clearBell },
              ] }))}>
              <span className={`led ${a.level === "bad" ? "bad" : "warn"}`} />
              <span className="grow"><b>{a.title}</b><small className="ellipsis">{a.detail} · {ago(a.ts)}</small></span>
              {!a.seen && <span className="chip warn sm">New</span>}
            </a>
          ))}
        </>}
        <div className="pop-head">Recent <a href="#/jobs" onClick={onClose}>Run history</a></div>
        {done.length === 0 && <div className="muted pop-empty">{cleared ? "Nothing new since you cleared." : "No runs yet."}</div>}
        {done.map(row)}
        {(done.length > 0 || shownAlerts.length > 0) && (
          <div className="pop-foot">
            <span className="muted">Run history and Monitor alerts are kept</span>
            <Btn sm icon="check" onClick={clear} title="Clear these notifications. Nothing is deleted.">Clear</Btn>
          </div>
        )}
      </>}
    </div>
  );
}

/** Quick theme switch in the top bar: every theme, Follow Windows, and a link to the full Appearance settings. */
function ThemeMenu() {
  const { appearance } = useApp();
  const { prefs, update, active } = appearance;
  const [open, setOpen] = useState(false);
  const wrap = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const f = (e: MouseEvent) => { if (wrap.current && !wrap.current.contains(e.target as Node)) setOpen(false); };
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); wrap.current?.querySelector<HTMLButtonElement>("button")?.focus(); } };
    addEventListener("mousedown", f); addEventListener("keydown", k);
    return () => { removeEventListener("mousedown", f); removeEventListener("keydown", k); };
  }, [open]);
  const cur = THEMES.find((t) => t.id === active);
  const pick = (t: (typeof THEMES)[number]) => update(prefs.followSystem ? (t.dark ? { darkTheme: t.id } : { lightTheme: t.id }) : { theme: t.id });
  // with Follow Windows on, a tick marks the theme used for each mode
  const chosen = (t: (typeof THEMES)[number]) => (prefs.followSystem ? (t.dark ? prefs.darkTheme : prefs.lightTheme) === t.id : active === t.id);
  return (
    <div className="activity-wrap" ref={wrap}>
      <button type="button" className={`iconbtn ${open ? "on" : ""}`} aria-label="Theme" aria-expanded={open} aria-haspopup="dialog"
        title={`Theme: ${cur?.name || active}`} onClick={() => setOpen(!open)}
        {...ctxMenu(() => ({ label: "Theme", width: 230, items: [
          ...([["Dark", true], ["Light", false]] as const).flatMap(([label, isDark]): MenuEntry[] => [
            { heading: prefs.followSystem ? `${label} (when Windows is ${label.toLowerCase()})` : label },
            ...THEMES.filter((t) => t.dark === isDark).map((t) => ({ label: t.name, title: t.sub, checked: chosen(t), onClick: () => pick(t) })),
          ]),
          "-",
          { label: "Follow Windows", checked: prefs.followSystem, onClick: () => update({ followSystem: !prefs.followSystem }) },
          { icon: "settings", label: "Appearance settings", onClick: () => { location.hash = "#/settings/appearance"; } },
        ] }))}>
        <Icon name="theme" size={16} />
      </button>
      {open && (
        <div className="popover themepop" role="dialog" aria-label="Theme">
          {([["Dark", true], ["Light", false]] as const).map(([label, isDark]) => (
            <div key={label} role="radiogroup" aria-label={`${label} themes`}>
              <div className="pop-head">{label}{prefs.followSystem && <span className="muted">used when Windows is {label.toLowerCase()}</span>}</div>
              <div className="theme-mini">
                {THEMES.filter((t) => t.dark === isDark).map((t) => {
                  const on = chosen(t);
                  return (
                    <button key={t.id} type="button" role="radio" aria-checked={on} className={`menuitem ${on ? "on" : ""}`} onClick={() => pick(t)} title={t.sub}>
                      <span className="swatch" aria-hidden="true" style={{ background: t.sw.bg, borderColor: t.sw.border }}>
                        <i style={{ background: t.sw.panel }} /><b style={{ background: t.sw.accent }} />
                      </span>
                      <span className="grow ellipsis">{t.name}</span>
                      {on && <Icon name="check" size={14} color="var(--accent)" />}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
          <div className="pop-foot">
            <label className="check"><input type="checkbox" checked={prefs.followSystem} onChange={(e) => update({ followSystem: e.target.checked })} /> Follow Windows</label>
            <a href="#/settings/appearance" onClick={() => setOpen(false)}>More settings</a>
          </div>
        </div>
      )}
    </div>
  );
}

const KEYS: [string, string][] = [
  ["Alt + Left", "Back to the previous screen, even another tool (the mouse Back button too). Clicking the left pane starts over."],
  ["Ctrl K", "Search, open a tool, or run one on an address"], ["?", "Show this list"],
  ["G then O", "Overview"], ["G then D", "Devices"], ["G then C", "Connections"], ["G then P", "Processes"], ["G then I", "Host dossier"],
  ["G then M", "Monitor"], ["G then N", "Connect"], ["G then T", "All tools"], ["G then H", "Run history"],
  ["G then W", "Networks (in Settings)"], ["G then S", "Settings"], ["Alt + Up / Down", "Move the focused sidebar section"], ["Alt + Left / Right", "Move the focused tab (Alt + Home / End: to the start or end)"],
  ["Shift + F10", "Right-click menu for the focused row, tab, address or sidebar item (the Menu key works too)"], ["Esc", "Close a menu or dialog"],
];

export function Shortcuts({ onClose }: { onClose: () => void }) {
  const ref = useDialog(onClose);
  return (
    <div className="scrim" onMouseDown={onClose}>
      <div className="dialog" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" ref={ref} tabIndex={-1} onMouseDown={(e) => e.stopPropagation()}>
        <div className="card-head"><h2>Keyboard shortcuts</h2><button className="iconbtn" aria-label="Close" onClick={onClose}><Icon name="x" size={16} /></button></div>
        <table className="t keys"><tbody>
          {KEYS.map(([k, d]) => <tr key={k}><td className="nowrap">{k.split(" ").map((p, i) => p === "then" || p === "+" || p === "/" ? <span key={i} className="muted"> {p} </span> : <kbd key={i}>{p}</kbd>)}</td><td>{d}</td></tr>)}
        </tbody></table>
      </div>
    </div>
  );
}

/** Grey blocks shaped like the content, shown while a page loads. */
export function Skeleton({ rows = 3, cards = 0 }: { rows?: number; cards?: number }) {
  return (
    <div className="page" aria-busy="true" aria-label="Loading">
      <div className="skel title" />
      {cards > 0 && <div className="grid g4">{Array.from({ length: cards }, (_, i) => <div key={i} className="skel card" />)}</div>}
      <div className="skeleton-list">{Array.from({ length: rows }, (_, i) => <span key={i} className="skel" />)}</div>
    </div>
  );
}

/** Restart the engine elevated (Windows asks for consent). Shown wherever "standard user" limits a feature. */
export function RestartAdmin({ chip, label = "Restart as administrator" }: { chip?: boolean; label?: string }) {
  const { toast } = useApp();
  const [open, setOpen] = useState(false);
  return (
    <>
      {chip
        ? <button type="button" className="userchip" onClick={() => setOpen(true)} title="Running as a standard user: some process details, SYN scans, packet capture and clean-up need admin rights. Click to restart as administrator.">
            <Icon name="lock" size={13} />Standard user</button>
        : <Btn sm icon="lock" onClick={() => setOpen(true)}>{label}</Btn>}
      {open && (
        <ConfirmDialog title="Restart as administrator?" confirm="Restart" danger={false} onClose={() => setOpen(false)}
          onConfirm={async () => { const r = await post<any>("/api/restart-admin", {}); toast(r.message); }}>
          <span className="muted">{restartAdminNote()}</span>
        </ConfirmDialog>
      )}
    </>
  );
}
