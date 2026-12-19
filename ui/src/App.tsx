import { createContext, DragEvent, KeyboardEvent, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { api, Job, onEvent, Tool } from "./api";
import { Icon } from "./icons";
import { ErrorBoundary } from "./ui";
import { Palette } from "./palette";
import { useAppearance } from "./theme";
import { Crumb, Shortcuts, StatusBar, Topbar, useActiveNetwork, useFavorites } from "./shell";
import { closeLayersFrom, closeTopLayer, labelStep, startOver, useLayers } from "./nav";
import { ctxMenu, MenuEntry, MenuHost } from "./menu";
import { AddrContextMenus } from "./grid";
import { onJobFinished, onJobStarted } from "./jobs";
import Overview from "./pages/Overview";
import Devices from "./pages/Devices";
import Connect from "./pages/Connect";
import Investigate from "./pages/Investigate";
import Connections from "./pages/Connections";
import Processes from "./pages/Processes";
import Monitor from "./pages/Monitor";
import Tools, { SectionLanding } from "./pages/Tools";
import Jobs from "./pages/Jobs";
import Settings from "./pages/Settings";
import { Welcome } from "./welcome";

/** A section of the Tools area, as the engine describes it (GET /api/sections). */
export interface Section {
  id: string; name: string; icon: string; description: string; shared: string[]; hidden: boolean;
  layout: "tabs" | "menu"; tools: Tool[];
}

/** A link at the end of a toast, e.g. "View" a run that just finished. */
export interface ToastLink { label: string; href: string }

interface Ctx {
  go: (path: string) => void; toast: (msg: string, tone?: "ok" | "bad", link?: ToastLink) => void; status: any; refreshStatus: () => void;
  theme: string; setTheme: (t: string) => void; tools: Tool[]; layout: ReturnType<typeof useToolLayout>;
  appearance: ReturnType<typeof useAppearance>; openPalette: (q?: string) => void;
  runTool: (id: string, params: Record<string, any>, autorun?: boolean) => void;
  favorites: ReturnType<typeof useFavorites>; network: ReturnType<typeof useActiveNetwork>;
  setTrail: (label: string | null) => void; openShortcuts: () => void; rail: boolean; setRail: (on: boolean) => void;
}
export const AppCtx = createContext<Ctx>(null as any);
export const useApp = () => useContext(AppCtx);

/** The places you go most. Everything else is a tool section, a footer link, or one Ctrl+K away. */
export const MAIN_NAV: [string, string, string][] = [
  ["overview", "Overview", "overview"], ["devices", "Devices", "devices"], ["connections", "Connections", "connections"], ["processes", "Processes", "cpu"],
  ["investigate", "Host dossier", "investigate"], ["monitor", "Monitor", "gauge"], ["connect", "Connect", "connect"],
];
/** The sidebar's top group under two small headings (Network, Investigate). */
export const NAV_GROUPS: [string, [string, string, string][]][] = [["Network", MAIN_NAV.slice(0, 4)], ["Investigate", MAIN_NAV.slice(4)]];
// "My networks" now lives in Settings > Networks; old #/owned links still land there
export const FOOT_NAV: [string, string, string][] = [["jobs", "Run history", "jobs"], ["settings", "Settings", "settings"]];
export const TITLES: Record<string, string> = { overview: "Overview", devices: "Devices", connect: "Connect", investigate: "Host dossier",
  tools: "Tools", section: "Tools", connections: "Connections", processes: "Processes", monitor: "Monitor", jobs: "Run history", owned: "My networks", settings: "Settings" };

/** The tab of a section you used last, or none (the section's landing page). */
export const lastTab = (s: Section): string | null => {
  const last = localStorage.getItem(`nt-suite-${s.id}`);
  return last && s.tools.some((t) => t.id === last) ? last : null;
};
export const sectionHref = (s: Section) => { const t = lastTab(s); return t ? `#/tools/${t}` : `#/section/${s.id}`; };

function route(): [string, string] {
  const [page, ...rest] = location.hash.replace(/^#\/?/, "").split("/");
  const arg = rest.join("/");
  if (page === "owned") return ["settings", "networks"];
  return [TITLES[page] ? page : "overview", arg ? decodeURIComponent(arg) : ""];
}

export function load<T>(key: string, fallback: T): T {
  try { return JSON.parse(localStorage.getItem(key) || "") as T; } catch { return fallback; }
}

/** Sections from the engine, in the order the user arranged them (sections, and tabs within each). */
export function useToolLayout(tools: Tool[], raw: any[]) {
  const [order, setOrder] = useState<{ sections: string[]; tools: Record<string, string[]> }>(() =>
    load("nt-sections", { sections: [], tools: {} }));
  useEffect(() => { localStorage.setItem("nt-sections", JSON.stringify(order)); }, [order]);

  const all: Section[] = useMemo(() => {
    const byId = new Map(tools.map((t) => [t.id, t]));
    const list = raw.map((s) => {
      const saved = order.tools[s.id] || [];
      const ids: string[] = [...s.tools].sort((a: string, b: string) =>
        (saved.indexOf(a) + 1 || 900 + s.tools.indexOf(a)) - (saved.indexOf(b) + 1 || 900 + s.tools.indexOf(b)));
      return { ...s, tools: ids.map((i) => byId.get(i)).filter(Boolean) as Tool[] };
    }).filter((s) => s.tools.length > 0);
    const rank = (id: string) => order.sections.indexOf(id) + 1 || 900 + raw.findIndex((x) => x.id === id);
    return list.sort((a, b) => rank(a.id) - rank(b.id));
  }, [tools, raw, order]);
  const sections = all.filter((s) => !s.hidden);

  const sectionOf = useCallback((toolId: string) => all.find((s) => s.tools.some((t) => t.id === toolId)), [all]);
  const moveTool = (sec: string, id: string, toIndex: number) => {
    const ids = all.find((s) => s.id === sec)!.tools.map((t) => t.id).filter((x) => x !== id);
    ids.splice(Math.max(0, Math.min(toIndex, ids.length)), 0, id);
    setOrder((o) => ({ ...o, tools: { ...o.tools, [sec]: ids } }));
  };
  const moveSection = (id: string, toIndex: number) => {
    const ids = sections.map((s) => s.id).filter((n) => n !== id);
    ids.splice(Math.max(0, Math.min(toIndex, ids.length)), 0, id);
    setOrder((o) => ({ ...o, sections: ids }));
  };
  const reset = () => setOrder({ sections: [], tools: {} });
  /** Put one section's tabs back in the default order (Reset tab order on its page). */
  const resetTools = (sec: string) => setOrder((o) => { const tools = { ...o.tools }; delete tools[sec]; return { ...o, tools }; });
  const toolsCustomized = (sec: string) => {
    const shown = all.find((s) => s.id === sec)?.tools.map((t) => t.id) || [];
    const def = (raw.find((s) => s.id === sec)?.tools || []).filter((id: string) => shown.includes(id));
    return shown.some((id, i) => id !== def[i]);
  };
  return { sections, all, sectionOf, moveTool, moveSection, reset, resetTools, toolsCustomized };
}

export default function App() {
  const [[page, arg], setRoute] = useState(route());
  const appearance = useAppearance();
  const [status, setStatus] = useState<any>(null);
  const [tools, setTools] = useState<Tool[]>([]);
  const [rawSections, setRawSections] = useState<any[]>([]);
  const [running, setRunning] = useState(0);
  const [counts, setCounts] = useState<{ devices: number; alerts: number; fresh: number; jobs: Job[] }>({ devices: 0, alerts: 0, fresh: 0, jobs: [] });
  // the sidebar folded to an icon rail (remembered); narrow windows fold it anyway
  const [rail, setRailState] = useState(() => localStorage.getItem("nt-rail") === "1");
  const setRail = useCallback((on: boolean) => { setRailState(on); localStorage.setItem("nt-rail", on ? "1" : "0"); }, []);
  const [toastMsg, setToastMsg] = useState<{ msg: string; tone: string; link?: ToastLink; n: number } | null>(null);
  const toastN = useRef(0);
  /** One toast at a time; a newer one replaces the older, and only its own timer clears it. */
  const showToast = useCallback((msg: string, tone: string, link: ToastLink | undefined, ms: number) => {
    const n = ++toastN.current;
    setToastMsg({ msg, tone, link, n });
    setTimeout(() => setToastMsg((t) => (t && t.n === n ? null : t)), ms);
  }, []);
  const [palette, setPalette] = useState<string | null>(null);
  const [shortcuts, setShortcuts] = useState(false);
  const [trail, setTrail] = useState<string | null>(null);
  const layers = useLayers();
  const [drag, setDrag] = useState<string | null>(null);
  const [over, setOver] = useState<{ id: string; after: boolean } | null>(null);
  const layout = useToolLayout(tools, rawSections);
  const favorites = useFavorites();
  const network = useActiveNetwork(status);

  useEffect(() => { const f = () => { setRoute(route()); setTrail(null); }; addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);

  const refreshStatus = useCallback(() => {
    api("/api/status").then(setStatus).catch(() => {});
    api<Tool[]>("/api/tools").then(setTools).catch(() => {});
    api<any[]>("/api/sections").then(setRawSections).catch(() => {});
  }, []);
  const refreshCounts = useCallback(() => {
    api("/api/overview").then((o) => { setRunning(o.running); setCounts({ devices: o.devices, alerts: o.alerts || 0, fresh: o.new || 0, jobs: o.jobs || [] }); }).catch(() => {});
  }, []);
  // Startup check: read the tool list again once the engine has settled, and whenever the connection comes back,
  // so the sidebar never stays on a partial list.
  useEffect(() => {
    refreshStatus(); refreshCounts();
    const t1 = setTimeout(refreshStatus, 2500), t2 = setTimeout(refreshStatus, 8000);
    return () => { clearTimeout(t1); clearTimeout(t2); };
  }, [refreshStatus, refreshCounts]);
  useEffect(() => onEvent((m) => {
    if (m.type === "hello") { refreshStatus(); refreshCounts(); }
    if (m.type === "job" || m.type === "devices_changed" || m.type === "alerts_changed") refreshCounts();
    // an add-on finished installing: tools that needed it may be ready now
    if (m.type === "job" && (m.job?.tool === "install_component" || m.job?.tool === "mac_vendor") && m.job.status && m.job.status !== "running") refreshStatus();
    if (m.type === "alert") {
      refreshCounts();
      const a = m.alert;
      showToast(`${a.title}. ${a.detail}`, a.level === "bad" ? "bad" : "ok", undefined, 8000);
      if (typeof Notification !== "undefined" && Notification.permission === "granted") {
        try { new Notification(`NetworkTools: ${a.title}`, { body: a.detail, tag: `nt-${a.id}` }); } catch { /* not supported */ }
      }
    }
  }), [refreshCounts, refreshStatus]);

  const go = useCallback((p: string) => { location.hash = `#/${p}`; }, []);
  const toast = useCallback((msg: string, tone: "ok" | "bad" = "ok", link?: ToastLink) => showToast(msg, tone, link, link ? 8000 : 5000), [showToast]);
  // Runs started from a button or menu say when they finish, unless that run (or its tool page) is on screen already.
  // Cancelled runs stay quiet: the person did that themselves.
  useEffect(() => onJobFinished(({ job, mine }) => {
    if (!mine || job.status === "cancelled") return;
    const h = location.hash;
    if (h.includes(job.id) || h === `#/tools/${job.tool}` || (job.tool === "investigate" && h.startsWith("#/investigate"))) return;
    const name = tools.find((t) => t.id === job.tool)?.name || job.tool;
    const link = { label: "View", href: `#/jobs/${job.id}` };
    if (job.status === "failed") toast(`${name} failed${job.error ? `: ${job.error}` : ""}`, "bad", link);
    else toast(`${name} finished${job.summary ? `: ${job.summary}` : ""}`, "ok", link);
  }), [tools, toast]);
  useEffect(() => onJobStarted((j) => {
    const name = tools.find((t) => t.id === j.tool)?.name || j.tool;
    toast(`${name} started. Progress shows at the bottom right.`, "ok", { label: "Watch", href: `#/jobs/${j.id}` });
  }), [tools, toast]);
  /** Open a tool with some settings filled in, and optionally start it straight away. */
  const runTool = useCallback((id: string, params: Record<string, any>, autorun = true) => {
    sessionStorage.setItem("nt-pending-run", JSON.stringify({ tool: id, params, autorun }));
    const target = `#/tools/${id}`;
    if (location.hash === target) dispatchEvent(new Event("nt-pending-run")); else location.hash = target;
  }, []);
  const { update: updateAppearance } = appearance;
  const setTheme = useCallback((t: string) => updateAppearance({ theme: t, followSystem: false }), [updateAppearance]);

  // Keyboard: Ctrl+K palette, ? shortcut list, G then a letter to jump
  const gPressed = useRef(0);
  useEffect(() => {
    const JUMP: Record<string, string> = { o: "overview", d: "devices", c: "connections", p: "processes", i: "investigate", m: "monitor", n: "connect",
      t: "tools", h: "jobs", w: "settings/networks", s: "settings" };
    const f = (e: globalThis.KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => (p === null ? "" : null)); return; }
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "b") { e.preventDefault(); setRailState((r) => { localStorage.setItem("nt-rail", r ? "0" : "1"); return !r; }); return; }
      const el = e.target as HTMLElement;
      if (e.ctrlKey || e.metaKey || e.altKey || el.closest?.("input, textarea, select, [contenteditable=true], .xterm")) return;
      if (e.key === "?") { e.preventDefault(); setShortcuts((s) => !s); return; }
      if (e.key === "Escape") {
        // a dialog, menu or the shortcut list closes first; otherwise Esc closes the open detail (selected process, device …)
        if (document.querySelector('[role="dialog"], [role="menu"]')) { setShortcuts(false); return; }
        if (closeTopLayer()) e.preventDefault();
        return;
      }
      if (e.key.toLowerCase() === "g") { gPressed.current = Date.now(); return; }
      if (Date.now() - gPressed.current < 1200 && JUMP[e.key.toLowerCase()]) { gPressed.current = 0; e.preventDefault(); startOver(); go(JUMP[e.key.toLowerCase()]); }
    };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  }, [go]);

  const activeSection = page === "tools" ? layout.sectionOf(arg) : page === "section" ? layout.all.find((s) => s.id === arg) : undefined;
  const Page = { overview: Overview, devices: Devices, connect: Connect, investigate: Investigate, connections: Connections, processes: Processes, monitor: Monitor,
    tools: Tools, section: SectionLanding, jobs: Jobs, settings: Settings }[page]!;

  // Breadcrumbs: Tools / DNS / Propagation, Devices / Archer GE650 …
  // Every segment but the last is a link. A segment on this same page closes the details opened after it
  // (a plain link to the hash you are already on would do nothing).
  const crumbs: Crumb[] = [];
  const closeAll = layers.length ? () => closeLayersFrom(0) : undefined;
  if (page === "tools" || page === "section") {
    if (page === "tools" && !arg) crumbs.push({ label: "All tools", href: "#/tools", onClick: closeAll });
    else crumbs.push({ label: "Tools", href: "#/tools" });
    if (activeSection) crumbs.push({ label: activeSection.name, href: `#/section/${activeSection.id}`, onClick: page === "section" ? closeAll : undefined });
    const t = tools.find((x) => x.id === arg);
    if (page === "tools" && t) crumbs.push({ label: t.tab || t.name, href: `#/tools/${t.id}`, onClick: closeAll });
  } else {
    crumbs.push({ label: TITLES[page], href: `#/${page}`, onClick: trail ? undefined : closeAll });
    if (trail) crumbs.push({ label: trail, href: location.hash || `#/${page}`, onClick: closeAll });
  }
  layers.forEach((l, i) => crumbs.push({ label: l.label, href: location.hash || `#/${page}`, onClick: () => closeLayersFrom(i + 1) }));
  const crumbText = crumbs[crumbs.length - 1].label;
  useEffect(() => { document.title = `${crumbText} · NetworkTools`; }, [crumbText]);
  // the name Back shows for this screen ("Back to Ping"): the page or tool, not a detail opened inside it
  const stepLabel = crumbs[crumbs.length - 1 - layers.length]?.label || crumbText;
  useEffect(() => { labelStep(stepLabel); }, [stepLabel, page, arg]);

  const dropProps = (id: string, onDrop: (after: boolean) => void) => ({
    onDragOver: (e: DragEvent) => {
      if (!drag) return;
      e.preventDefault();
      const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
      setOver({ id, after: e.clientY > r.top + r.height / 2 });
    },
    onDragLeave: () => setOver((o) => (o?.id === id ? null : o)),
    onDrop: (e: DragEvent) => { e.preventDefault(); if (drag) onDrop(over?.after ?? false); setDrag(null); setOver(null); },
  });
  const dropCls = (id: string) => (over?.id === id ? (over.after ? "drop-after" : "drop-before") : "");

  // right-click on the sidebar: open, open in a new window, and (sections) move or reset the order
  const linkMenu = (href: string, label: string, more: MenuEntry[] = []) => ctxMenu(() => ({ label: `${label} options`, head: label, items: [
    { icon: "arrow", label: "Open", onClick: () => { startOver(); location.hash = href; } },
    { icon: "external", label: "Open in new window", onClick: () => { window.open(href, "_blank", "noopener"); } },
    ...more, "-", railItem,
  ] }));
  const navLink = ([id, label, icon]: [string, string, string]) => (
    <a key={id} href={`#/${id}`} title={label} className={page === id ? "active" : ""} aria-current={page === id ? "page" : undefined}
      {...linkMenu(`#/${id}`, label)}>
      <Icon name={icon} size={16} color={page === id ? "var(--accent)" : "currentColor"} /><span className="lbl">{label}</span>
      {id === "monitor" && counts.alerts > 0 && <span className="pill warn" title="New alerts">{counts.alerts}</span>}
    </a>
  );
  // one "Finish setup" entry instead of a dot on every section (the installer itself is not a tool that needs setup)
  const needSetup = tools.filter((t) => !t.ready && t.id !== "install_component").length;
  const railItem = { icon: rail ? "arrow" : "back", label: rail ? "Expand sidebar" : "Collapse to icons", hint: "Ctrl+B", onClick: () => setRail(!rail) };
  const favTools = favorites.ids.map((id) => tools.find((t) => t.id === id)).filter(Boolean) as Tool[];

  return (
    <AppCtx.Provider value={{ go, toast, status, refreshStatus, theme: appearance.active, setTheme, tools, layout, appearance,
      openPalette: (q = "") => setPalette(q), runTool, favorites, network, setTrail, openShortcuts: () => setShortcuts(true), rail, setRail }}>
      <div className={`app ${rail ? "rail" : ""}`}>
        <nav className="sidebar" aria-label="Main" {...ctxMenu(() => ({ label: "Sidebar", items: [railItem] }))}>
          <div className="brand-row">
            <a className="brand" href="#/overview" title="NetworkTools">
              <span className="brand-mark"><Icon name="brand" size={16} color="var(--btn-text)" /></span><span className="lbl">NetworkTools</span>
            </a>
            <button type="button" className="iconbtn rail-toggle" onClick={() => setRail(!rail)} aria-pressed={rail}
              aria-label={rail ? "Expand sidebar" : "Collapse sidebar to icons"} title={`${rail ? "Expand sidebar" : "Collapse to icons"} (Ctrl+B)`}>
              <Icon name={rail ? "arrow" : "back"} size={16} />
            </button>
          </div>

          {NAV_GROUPS.map(([head, items]) => (
            <div key={head} className="nav-grp" role="group" aria-label={head}>
              <div className="nav-head"><span className="lbl">{head}</span></div>
              {items.map(navLink)}
            </div>
          ))}

          {favTools.length > 0 && <>
            <div className="nav-head"><span className="lbl">Favorites</span></div>
            {favTools.map((t) => {
              const on = page === "tools" && arg === t.id;
              return (
                <a key={t.id} href={`#/tools/${t.id}`} title={t.name} className={on ? "active" : ""} aria-current={on ? "page" : undefined}
                  {...linkMenu(`#/tools/${t.id}`, t.name, ["-", { icon: "star", label: "Remove from favorites", onClick: () => favorites.toggle(t.id) }])}>
                  <Icon name={t.icon} size={16} color={on ? "var(--accent)" : "currentColor"} /><span className="lbl ellipsis">{t.name}</span>
                </a>
              );
            })}
          </>}

          <div className="nav-head"><span className="lbl">Tools</span><a className="all lbl" href="#/tools">All tools</a></div>
          {layout.sections.map((s, si) => {
            const on = activeSection?.id === s.id;
            return (
              <a key={s.id} href={sectionHref(s)} draggable title={`${s.name} · ${s.tools.length} tool${s.tools.length === 1 ? "" : "s"}. Drag to reorder; Alt+Up or Alt+Down also moves it.`}
                className={`${on ? "active" : ""} ${dropCls(s.id)} ${drag === s.id ? "dragging" : ""}`} aria-current={on ? "page" : undefined}
                onDragStart={(e) => { e.dataTransfer.effectAllowed = "move"; setDrag(s.id); }}
                onDragEnd={() => { setDrag(null); setOver(null); }}
                onKeyDown={(e: KeyboardEvent) => { if (e.altKey && (e.key === "ArrowUp" || e.key === "ArrowDown")) { e.preventDefault(); layout.moveSection(s.id, si + (e.key === "ArrowUp" ? -1 : 1)); } }}
                {...dropProps(s.id, (after) => layout.moveSection(drag!, si + (after ? 1 : 0) - (layout.sections.findIndex((x) => x.id === drag) < si ? 1 : 0)))}
                {...linkMenu(sectionHref(s), s.name, ["-",
                  { icon: "up", label: "Move up", hint: "Alt+Up", disabled: si === 0, onClick: () => layout.moveSection(s.id, si - 1) },
                  { icon: "down", label: "Move down", hint: "Alt+Down", disabled: si === layout.sections.length - 1, onClick: () => layout.moveSection(s.id, si + 1) },
                  { icon: "refresh", label: "Reset sidebar order", title: "Put every section and tab back in the default order", onClick: layout.reset },
                ])}>
                <Icon name={s.icon} size={16} color={on ? "var(--accent)" : "currentColor"} /><span className="lbl">{s.name}</span>
              </a>
            );
          })}

          <div className="nav-foot">
            {needSetup > 0 && (
              <a href="#/settings/addons" className={`setup-link ${page === "settings" && arg === "addons" ? "active" : ""}`}
                title={`${needSetup} tool${needSetup === 1 ? "" : "s"} need${needSetup === 1 ? "s" : ""} an add-on or a setting. Each section shows which.`}
                {...linkMenu("#/settings/addons", "Finish setup", [{ icon: "install", label: "Install add-ons", onClick: () => go("tools/install_component") }])}>
                <Icon name="install" size={16} /><span className="lbl">Finish setup</span><span className="pill setup">{needSetup}</span>
              </a>
            )}
            {FOOT_NAV.map(navLink)}
          </div>
        </nav>
        <div className="main-col">
          <Topbar crumbs={crumbs} running={running} alerts={counts.alerts} />
          <main className="main">
            <ErrorBoundary key={`${page}/${arg}`} page label={crumbText}><Page arg={arg} /></ErrorBoundary>
          </main>
          <StatusBar running={running} alerts={counts.alerts} devices={counts.devices} fresh={counts.fresh} jobs={counts.jobs} />
        </div>
      </div>
      {palette !== null && <Palette initial={palette} onClose={() => setPalette(null)} />}
      {shortcuts && <Shortcuts onClose={() => setShortcuts(false)} />}
      <Welcome />
      <MenuHost />
      <AddrContextMenus />
      {toastMsg && (
        <div className={`toast ${toastMsg.tone === "bad" ? "bad" : ""}`} role="status">
          <span className="toast-msg">{toastMsg.msg}</span>
          {toastMsg.link && <a className="toast-link" href={toastMsg.link.href} onClick={() => setToastMsg(null)}>{toastMsg.link.label}</a>}
          <button type="button" className="iconbtn xs toast-x" aria-label="Dismiss" onClick={() => setToastMsg(null)}><Icon name="x" size={12} /></button>
        </div>
      )}
    </AppCtx.Provider>
  );
}
