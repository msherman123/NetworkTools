import { useCallback, useEffect, useRef, useState } from "react";
import { ago, api, Job, onEvent, post } from "./api";
import { load, useApp } from "./App";
import { Icon } from "./icons";
import { Btn, useDialog } from "./ui";
import { ConfirmDialog } from "./manage";
import { statusChip } from "./jobview";
import { THEMES } from "./theme";
import { ctxMenu, MenuEntry } from "./menu";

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

/** Slim bar above every page: where you are, the active network, activity, and engine state. */
export interface Crumb { label: string; href?: string; onClick?: () => void }

export function Topbar({ crumbs, running, alerts }: { crumbs: Crumb[]; running: number; alerts: number }) {
  const { network, status, openShortcuts, go } = useApp();
  const [open, setOpen] = useState(false);
  const iface = (status?.interfaces || []).find((i: any) => i.ip && !i.ip.startsWith("127.")) || status?.interfaces?.[0];
  return (
    <header className="topbar">
      <nav className="crumbs" aria-label="Breadcrumb">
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
            <select value={network.value} onChange={(e) => { if (e.target.value === "__manage") go("owned"); else network.set(e.target.value); }} aria-label="Active network">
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
            <Icon name="bell" size={17} />
            {running + alerts > 0 && <span className={`badge ${alerts ? "warn" : ""}`}>{running + alerts}</span>}
          </button>
          {open && <Activity onClose={() => setOpen(false)} />}
        </div>
        <ThemeMenu />
        {status && !status.admin && /windows/i.test(status.platform || "") && <RestartAdmin chip />}
        <button type="button" className="iconbtn" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)" onClick={openShortcuts}><Icon name="keyboard" size={17} /></button>
        <span className="engine-dot" role="status" aria-label={status ? "Engine connected" : "Connecting to engine"} title={status ? `Engine running${iface?.ip ? ` · ${iface.ip}` : ""}${status.admin ? " · admin" : " · standard user"} · v${status.version}` : "Connecting to engine"}>
          <span className="led" style={{ background: status ? "var(--ok)" : "var(--warn)" }} />
        </span>
      </div>
    </header>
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
  ["Ctrl K", "Search, open a tool, or run one on an address"], ["?", "Show this list"],
  ["G then O", "Overview"], ["G then D", "Devices"], ["G then C", "Connections"], ["G then P", "Processes"], ["G then I", "Host dossier"],
  ["G then M", "Monitor"], ["G then N", "Connect"], ["G then T", "All tools"], ["G then H", "Run history"],
  ["G then W", "My networks"], ["G then S", "Settings"], ["Alt + Up / Down", "Move the focused sidebar section"], ["Alt + Left / Right", "Move the focused tab (Alt + Home / End: to the start or end)"],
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
          <span className="muted">Windows will ask for permission. NetworkTools then opens again in a new browser tab with full rights; running tools in this tab stop.</span>
        </ConfirmDialog>
      )}
    </>
  );
}
