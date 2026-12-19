import { ClearHistoryButton } from "../manage";
import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ago, api, dedupeJobs, Job, onEvent, Tool, ToolField } from "../api";
import { Section, useApp } from "../App";
import { Icon } from "../icons";
import { JobView, ResultsToolbar, statusChip } from "../jobview";
import { RunButton, startJob, useLive } from "../jobs";
import { noteRecentTool, Skeleton } from "../shell";
import { FolderInput, LiveSelect } from "../recover";
import { BluetoothPanel } from "../bluetooth";
import { WifiPanel } from "../wifi";
import { SftpPanel } from "../sftp";
import { ProgramPanel } from "../programs";
import { Btn, Chip, Collapsible, Empty, ErrorBoundary, InfoTip, PageHead, Search, Tabs, Tile } from "../ui";

/** Settings shown up front come from the engine (Tool.basic); the rest fold under "Advanced options". */
export function isBasic(tool: Tool, f: ToolField, i: number) {
  if (tool.basic) return tool.basic.includes(f.name);
  return f.required || i === 0;
}

/** Live panels a tool shows above its settings without a run (Tool.panel in the engine). */
const PANELS: Record<string, () => JSX.Element> = { bluetooth: BluetoothPanel, wifi: WifiPanel, sftp: SftpPanel };

/** Friendly names of the add-ons the engine can install (Install add-ons tool items). */
export const ADDON_LABEL: Record<string, string> = { wireshark: "Wireshark", npcap: "Npcap", nmap: "Nmap", testdisk: "TestDisk and PhotoRec", winfr: "Windows File Recovery" };

/** One setup message everywhere: what is missing, and a button that installs it when the app can. */
export function SetupPanel({ title, text, addon, compact }: { title: string; text: string; addon?: string | null; compact?: boolean }) {
  const { runTool, go } = useApp();
  const winOnly = /^windows only/i.test(text.trim());
  return (
    <section className={`setup ${compact ? "compact" : "card"}`} role="status">
      <Tile icon={winOnly ? "monitor" : "install"} size={compact ? 32 : 40} tone="warn" />
      <div className="grow">
        <b>{title}</b>
        <p>{winOnly ? "This runs on Windows only, so it is not available on this computer." : text}</p>
      </div>
      {addon && <span className="row" style={{ gap: 8 }}>
        <Btn kind="primary" icon="download" onClick={() => runTool("install_component", { item: addon }, true)}>Install {ADDON_LABEL[addon] || addon}</Btn>
        {!compact && <Btn kind="ghost" onClick={() => go("settings/addons")}>All add-ons</Btn>}
      </span>}
    </section>
  );
}

function useLastRuns() {
  const [jobs, setJobs] = useState<Job[]>([]);
  useEffect(() => { api<Job[]>("/api/jobs").then(setJobs).catch(() => {}); }, []);
  return (id: string) => jobs.find((j) => j.tool === id);
}

function FavStar({ tool }: { tool: Tool }) {
  const { favorites } = useApp();
  const on = favorites.has(tool.id);
  return (
    <button type="button" className={`iconbtn star ${on ? "on" : ""}`} aria-pressed={on} onClick={(e) => { e.preventDefault(); e.stopPropagation(); favorites.toggle(tool.id); }}
      title={on ? "Remove from favorites" : "Add to favorites (shown at the top of the sidebar)"} aria-label={on ? `Remove ${tool.name} from favorites` : `Add ${tool.name} to favorites`}>
      <Icon name="star" size={16} />
    </button>
  );
}

export default function Tools({ arg }: { arg?: string }) {
  const { tools, layout } = useApp();
  const tool = tools.find((t) => t.id === arg);
  if (!tools.length) return <Skeleton rows={4} cards={4} />;
  if (!tool) return <Catalog />;
  const section = layout.sectionOf(tool.id);
  return <Workspace key={tool.id} tool={tool} section={section} />;
}

/** Cards for a list of tools: purpose, readiness and last run. */
function ToolCards({ list }: { list: Tool[] }) {
  const lastRun = useLastRuns();
  return (
    <div className="toolcards">
      {list.map((t) => {
        const last = lastRun(t.id);
        return (
          <a key={t.id} className="toolcard" href={`#/tools/${t.id}`} aria-label={`Open ${t.name}`}>
            <div className="row" style={{ gap: 12, alignItems: "flex-start" }}>
              <Tile icon={t.icon} size={36} tone="accent" />
              <span className="stack grow"><b>{t.name}</b><small className="clamp2" title={t.description}>{t.tagline || t.description}</small></span>
              <FavStar tool={t} />
            </div>
            <div className="row toolcard-foot">
              {!t.ready ? <Chip sm tone="warn" icon="alert">Needs setup</Chip>
                : <span className="muted ellipsis" style={{ minWidth: 0, flex: 1 }} title={last?.summary || undefined}>{last ? <>Last run {ago(last.started)}{last.summary ? ` · ${last.summary}` : ""}</> : "Never run"}</span>}
              {t.ready && last && last.status !== "done" && statusChip(last.status)}
              <span className="toolcard-go" aria-hidden="true"><Icon name="arrow" size={16} /></span>
            </div>
          </a>
        );
      })}
    </div>
  );
}

/** A section with no tab chosen: a card for each of its tools. */
export function SectionLanding({ arg }: { arg?: string }) {
  const { layout, tools } = useApp();
  const s = layout.all.find((x) => x.id === arg);
  if (!tools.length) return <Skeleton rows={4} cards={3} />;
  if (!s) return <div className="page"><Empty icon="tools" title="Section not found"><a href="#/tools">See all tools</a></Empty></div>;
  return (
    <div className="page">
      <PageHead title={s.name} sub={s.description} icon={s.icon}>
        <Btn kind="ghost" icon="tools" onClick={() => (location.hash = "#/tools")}>All tools</Btn>
      </PageHead>
      <ToolCards list={s.tools} />
    </div>
  );
}

/** Tabs across the top for up to 6 tools; a side menu, grouped under headings, from 7 tools. */
function SectionNavTabs({ section, current }: { section: Section; current: string }) {
  const { layout } = useApp();
  if (section.layout === "menu") return null;
  return <Tabs label={`${section.name} tools`} value={current}
    onMove={(id, to) => layout.moveTool(section.id, id, to)} onReset={() => layout.resetTools(section.id)} customized={layout.toolsCustomized(section.id)}
    items={section.tools.map((t) => ({ id: t.id, label: t.name, icon: t.icon, href: `#/tools/${t.id}`, dot: t.ready ? undefined : "Needs setup" }))} />;
}

function SectionMenu({ section, current }: { section: Section; current: string }) {
  const groups = useMemo(() => {
    const m = new Map<string, Tool[]>();
    section.tools.forEach((t) => { const g = t.subgroup || "Tools"; m.set(g, [...(m.get(g) || []), t]); });
    return [...m.entries()];
  }, [section]);
  return (
    <nav className="secmenu" aria-label={`${section.name} tools`}>
      {groups.map(([g, list]) => (
        <div key={g}>
          <div className="secmenu-head">{g}</div>
          {list.map((t) => (
            <a key={t.id} href={`#/tools/${t.id}`} className={t.id === current ? "on" : ""} aria-current={t.id === current ? "page" : undefined}>
              <Icon name={t.icon} size={16} /><span className="ellipsis">{t.name}</span>{!t.ready && <span className="tooldot" title="Needs setup" />}
            </a>
          ))}
        </div>
      ))}
    </nav>
  );
}

function Catalog() {
  const { layout } = useApp();
  const { all, reset } = layout;
  const [q, setQ] = useState("");
  const needle = q.trim().toLowerCase();
  return (
    <div className="page">
      <PageHead title="All tools" sub="Every tool by section. Star a tool to pin it to the sidebar, and press Ctrl+K to run one on an address.">
        <Search value={q} onChange={setQ} placeholder="Find a tool" />
        <Btn icon="refresh" kind="ghost" onClick={reset} title="Put sections and tabs back in the default order">Reset order</Btn>
      </PageHead>
      {all.map((s) => {
        const list = s.tools.filter((t) => !needle || `${t.name} ${t.description} ${s.name}`.toLowerCase().includes(needle));
        if (!list.length) return null;
        return (
          <section key={s.id} className="catsec">
            <div className="row" style={{ gap: 12 }}>
              <Icon name={s.icon} size={16} /><h2 className="catsec-title">{s.hidden ? s.name : <a href={`#/section/${s.id}`}>{s.name}</a>}</h2>
              <span className="muted">{list.length} {list.length === 1 ? "tool" : "tools"}</span>
            </div>
            <ToolCards list={list} />
          </section>
        );
      })}
    </div>
  );
}

function Workspace({ tool, section }: { tool: Tool; section?: Section }) {
  const { toast, refreshStatus, network } = useApp();
  const sid = section?.id;
  const shared = (section?.shared || []).filter((k) => tool.fields.some((f) => f.name === k));
  useEffect(() => { noteRecentTool(tool.id); if (sid) localStorage.setItem(`nt-suite-${sid}`, tool.id); }, [tool.id, sid]);
  const isNetField = (f: ToolField) => f.name === "network" || f.name === "cidr";
  const [values, setValues] = useState<Record<string, any>>(() => {
    let saved: Record<string, any> = {};
    try { saved = JSON.parse(localStorage.getItem(`nt-params-${tool.id}`) || "{}"); } catch { /* none saved */ }
    // Settings shared across a section's tabs (e.g. the DNS name) follow you from tab to tab
    try { Object.assign(saved, JSON.parse(sessionStorage.getItem(`nt-suite-shared-${sid}`) || "{}")); } catch { /* none */ }
    return Object.fromEntries(tool.fields.map((f) => {
      let v = f.type === "password" ? "" : saved[f.name] ?? f.default ?? (f.type === "bool" ? false : "");
      // the active network (top bar) is the default for network fields
      if (isNetField(f) && !saved[f.name] && network.value) v = network.value;
      return [f.name, v];
    }));
  });
  // The active network is known only once the PC's networks have loaded: fill it into empty network fields then.
  useEffect(() => {
    if (!network.value) return;
    setValues((v) => {
      const empty = tool.fields.filter((f) => isNetField(f) && !v[f.name]);
      return empty.length ? { ...v, ...Object.fromEntries(empty.map((f) => [f.name, network.value])) } : v;
    });
  }, [network.value, tool.fields]);
  useEffect(() => {
    if (!sid || !shared.length) return;
    let cur: Record<string, any> = {};
    try { cur = JSON.parse(sessionStorage.getItem(`nt-suite-shared-${sid}`) || "{}"); } catch { /* none */ }
    shared.forEach((k) => { cur[k] = values[k]; });
    sessionStorage.setItem(`nt-suite-shared-${sid}`, JSON.stringify(cur));
  }, [values]); // eslint-disable-line react-hooks/exhaustive-deps
  const [runs, setRuns] = useState<Job[]>([]);
  const [jobId, setJobId] = useState<string | null>(null);
  const liveRun = useLive(jobId);
  const [busy, setBusy] = useState(false);
  const [adv, setAdv] = useState(false);
  const [autorun, setAutorun] = useState(0);
  const [collapsed, setCollapsed] = useState(false);
  const first = useRef(true);
  const handedOver = useRef(false);

  /** Put a run's settings back in the form, so the form always describes the results on screen. */
  const fillFrom = useCallback((j: Job | undefined) => {
    if (!j?.params) return;
    setValues((v) => ({ ...v, ...Object.fromEntries(Object.entries(j.params).filter(([k]) =>
      tool.fields.some((f) => f.name === k && f.type !== "password"))) }));
  }, [tool.fields]);

  // A run handed over from Ctrl+K or another page: fill in its settings, and start it when asked
  useEffect(() => {
    const take = () => {
      let p: any = null;
      try { p = JSON.parse(sessionStorage.getItem("nt-pending-run") || "null"); } catch { /* none */ }
      if (!p || p.tool !== tool.id) return;
      sessionStorage.removeItem("nt-pending-run");
      handedOver.current = true;
      setValues((v) => ({ ...v, ...Object.fromEntries(Object.entries(p.params || {}).filter(([k]) => tool.fields.some((f) => f.name === k))) }));
      if (p.autorun && tool.ready) setAutorun((n) => n + 1); else setCollapsed(false);
    };
    take();
    addEventListener("nt-pending-run", take);
    return () => removeEventListener("nt-pending-run", take);
  }, [tool]);

  // Runs started before "Clear results" was pressed are not shown again on their own (Run history keeps them).
  const clearedKey = `nt-cleared-${tool.id}`;
  const clearedAt = () => Number(localStorage.getItem(clearedKey) || 0);
  const loadRuns = useCallback(() => {
    api<Job[]>("/api/jobs").then((all) => {
      const mine = dedupeJobs(all.filter((j: Job) => j.tool === tool.id));
      const latest = mine.find((j: Job) => j.started > clearedAt());
      setRuns(mine);
      setJobId((cur) => (cur && mine.some((j: Job) => j.id === cur)) ? cur : latest?.id ?? null);
      // Coming back to a tool: show its last result with the settings that made it, and fold the form away
      if (first.current) {
        first.current = false;
        if (latest && !handedOver.current) { fillFrom(latest); setCollapsed(true); }
      }
    }).catch(() => {});
  }, [tool.id, fillFrom]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { loadRuns(); return onEvent((m) => {
    if ((m.type === "job" && m.job.tool === tool.id) || m.type === "jobs_cleared") loadRuns();
  }); }, [loadRuns, tool.id]);

  const clearRuns = () => { setJobId(null); setCollapsed(false); loadRuns(); };
  /** Back to the empty page with the settings open; the run stays in Run history and the run picker. */
  const clearResults = () => {
    localStorage.setItem(clearedKey, String(Math.max(Date.now() / 1000, ...runs.map((j) => j.started))));
    setJobId(null); setCollapsed(false);
  };
  const pick = (id: string) => { setJobId(id); fillFrom(runs.find((j) => j.id === id)); };

  const run = async (e?: FormEvent, override?: Record<string, any>) => {
    e?.preventDefault();
    setBusy(true);
    try {
      const params = Object.fromEntries(Object.entries(override || values).map(([k, v]) => {
        const f = tool.fields.find((x) => x.name === k);
        return [k, f?.type === "int" && v !== "" ? Number(v) : v];
      }));
      localStorage.setItem(`nt-params-${tool.id}`, JSON.stringify(Object.fromEntries(Object.entries(params).filter(([k]) =>
        tool.fields.find((f) => f.name === k)?.type !== "password"))));
      if (override) fillFrom({ params: override } as Job);
      const r = await startJob(tool.id, params);
      setJobId(r.id);
      setCollapsed(true); // results get the room; Edit settings brings the form back
      if (tool.id === "mac_vendor" || tool.id === "install_component") setTimeout(refreshStatus, 1500);
    } catch (err: any) { toast(err.message, "bad"); } finally { setBusy(false); }
  };

  useEffect(() => { if (autorun) run(); }, [autorun]); // eslint-disable-line react-hooks/exhaustive-deps

  const shown = tool.fields.filter((f) => !f.show_if || Object.entries(f.show_if).every(([k, vals]) => vals.includes(values[k])));
  // basic fields in the order the tool lists them (most important first), the rest under Advanced options
  const basic = shown.filter((f) => isBasic(tool, f, tool.fields.indexOf(f)))
    .sort((a, b) => (tool.basic ? tool.basic.indexOf(a.name) - tool.basic.indexOf(b.name) : 0));
  const advanced = shown.filter((f) => !basic.includes(f));
  const changed = advanced.filter((f) => f.type !== "password" && values[f.name] !== (f.default ?? (f.type === "bool" ? false : ""))).length;
  const fieldEl = (f: ToolField) => <FieldInput key={f.name} f={f} value={values[f.name]} set={(v) => setValues((s) => ({ ...s, [f.name]: v }))} />;
  const job = runs.find((j) => j.id === jobId);
  const sameSettings = !!liveRun && Object.entries(liveRun.job.params || {}).every(([k, v]) => String(values[k] ?? "") === String(v ?? ""));
  const summary = basic.filter((f) => f.type !== "password").map((f) => {
    const v = values[f.name];
    if (f.type === "bool") return v ? f.label : null;
    if (f.type === "select") return f.options.find((o) => o.value === v)?.label ?? (f.options_from && v ? String(v) : null);
    return v === "" || v === undefined || v === null ? null : String(v);
  }).filter(Boolean).join(" · ") || "Usual settings";
  const note = tool.ready && tool.status && tool.status !== "Ready" ? tool.status : "";
  const info = <InfoTip label={`About ${tool.name}`}>{tool.description}{note && <><br /><br />{note}</>}</InfoTip>;

  const inSection = !!section && !section.hidden;
  const tagline = tool.tagline || tool.description;
  // One header for every tool page: the tool's own title and one-line purpose, the section's tool tabs
  // underneath and the page actions on the right. The way back to the section is the breadcrumb in the top
  // bar (Tools / Section / Tool), so the page no longer repeats it as a "< Section" link.
  const head = (
    <PageHead compact={inSection} title={tool.name} sub={tagline} icon={tool.icon} badges={info}
      tabs={inSection && section!.layout === "tabs" ? <SectionNavTabs section={section!} current={tool.id} /> : undefined}>
      <FavStar tool={tool} />
      {inSection && <Btn kind="ghost" icon="tools" onClick={() => (location.hash = "#/tools")}>All tools</Btn>}
    </PageHead>
  );

  // Settings sit above the results and fold down / up in place, so results always keep the full width.
  // The whole heading (icon, title, summary) is the toggle; Edit settings stays as a visible shortcut.
  const canFold = !!jobId;
  const settingsCard = (
    <section className="card settings-card">
      <div className="card-head">
        {canFold ? (
          <button type="button" className="settings-toggle" aria-expanded="true" title="Fold the settings away" onClick={() => setCollapsed(true)}>
            <Icon name="settings" size={16} /><h2>Settings</h2>
            <span className="chev up" aria-hidden="true"><Icon name="chev" size={16} /></span>
          </button>
        ) : <span className="row" style={{ gap: 8 }}><Icon name="settings" size={16} /><h2>Settings</h2></span>}
      </div>
      <form onSubmit={run} className="settings-form">
        {tool.note && <ToolNote toolId={tool.id} text={tool.note} />}
        {tool.fields.length === 0 && <div className="muted">This tool has no settings. Press Run.</div>}
        {basic.length === 0 && tool.fields.length > 0 && <div className="muted">Ready to run with the usual settings.</div>}
        {basic.length > 0 && <div className="settings-grid">{basic.map(fieldEl)}</div>}
        {advanced.length > 0 && (
          <Collapsible variant="inline" title="Advanced options" open={adv} onToggle={setAdv}
            hint={changed ? `${changed} changed` : `${advanced.length} more`}>
            <div className="settings-grid">{advanced.map(fieldEl)}</div>
          </Collapsible>
        )}
        {tool.admin_note && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{tool.admin_note}</div>}
        <span className="row" style={{ gap: 8 }}>
          {/* while the shown run is going and the settings still match it, Run shows that run's progress;
              change a setting and it is a plain Run button again, for a second run alongside */}
          {liveRun && sameSettings
            ? <RunButton live={liveRun} run={() => {}} label={tool.run_label || "Run"} name={tool.name} stoppable={tool.stoppable} />
            : <Btn type="submit" kind="primary" icon="play" disabled={busy}>{tool.run_label || "Run"}</Btn>}
          {canFold && <Btn type="button" kind="ghost" onClick={() => setCollapsed(true)}>Hide settings</Btn>}
        </span>
      </form>
    </section>
  );

  const picker = runs.length > 0 && (
    <span className="row runpicker" style={{ gap: 4 }}>
      <select className="input sm" value={jobId || ""} onChange={(e) => pick(e.target.value)} aria-label="Show an earlier run" title="Earlier runs of this tool">
        {!jobId && <option value="" disabled>Show an earlier run…</option>}
        {runs.slice(0, 20).map((j, i) => <option key={j.id} value={j.id}>{i === 0 ? "Latest · " : ""}{ago(j.started)} · {(j.summary || j.error || "Running…").slice(0, 60)}</option>)}
      </select>
      <ClearHistoryButton tool={tool.id} iconOnly onDone={clearRuns} />
    </span>
  );

  const results = (
    <section className="card" style={{ minHeight: jobId ? undefined : 240, minWidth: 0 }}>
      <div className="card-head wrap"><h2>Results</h2>
        <span className="row wrap" style={{ gap: 8, marginLeft: "auto" }}>
          {(runs.length > 1 || !jobId) && picker}
          {jobId && <ResultsToolbar jobId={jobId} tool={tool} onRunAgain={job && !busy && tool.ready && !liveRun ? () => run(undefined, job.params) : undefined} onClear={clearResults} />}
        </span>
      </div>
      {jobId ? <JobView jobId={jobId} /> : tool.ready
        ? <Empty icon={tool.icon} title="No results yet">Choose the settings and press Run. Results and the exact commands appear here.</Empty>
        : <Empty icon={tool.icon} title="No results yet">Results appear here once {tool.name} is set up.</Empty>}
    </section>
  );

  const Panel = tool.panel ? PANELS[tool.panel] : undefined;
  const panel = Panel && tool.ready ? <ErrorBoundary label="This panel"><Panel /></ErrorBoundary> : null;
  const required = (tool.needs || []).filter((n) => n.required).map((n) => n.id);
  const optional = (tool.needs || []).filter((n) => !n.required).map((n) => n.id);
  // A missing program gets the shared "needs X" panel (Install, Download, Browse, manual steps); other setup
  // problems (Windows only, no winget) keep the plain message.
  const setup = required.length
    ? <ProgramPanel ids={required} required anyOf={tool.needs_any_one} status={tool.status} />
    : <SetupPanel title={`${tool.name} needs setup`} text={tool.status} addon={tool.addon} />;
  const extras = optional.length ? <ProgramPanel ids={optional} dismissKey={tool.id} /> : null;

  const body = !tool.ready ? (
    <>{setup}{jobId && results}</>
  ) : tool.panel_only ? (
    <>{extras}{panel}</>
  ) : collapsed && jobId ? (
    <>
      {extras}
      {panel}
      <div className="runbar card">
        <button type="button" className="settings-toggle grow" aria-expanded="false" title="Show the settings" onClick={() => setCollapsed(false)}>
          <Icon name="settings" size={16} />
          <span className="ellipsis"><b>Settings</b> <span className="muted">{summary}</span></span>
          <span className="chev" aria-hidden="true"><Icon name="chev" size={16} /></span>
        </button>
        <Btn sm icon="edit" onClick={() => setCollapsed(false)}>Edit settings</Btn>
      </div>
      {results}
    </>
  ) : (
    <>
      {extras}
      {panel}
      {settingsCard}
      {results}
    </>
  );

  return (
    <div className="page">
      {head}
      {section?.layout === "menu" ? <div className="withmenu"><SectionMenu section={section} current={tool.id} /><div className="withmenu-body">{body}</div></div> : body}
    </div>
  );
}

/** A tool's explainer note ("What is GATT? …"). It can be closed with its × button or Esc, stays closed
 *  (remembered per tool in localStorage nt-note-hidden-<tool>), and a small link in its place shows it again. */
export function ToolNote({ toolId, text }: { toolId: string; text: string }) {
  const key = `nt-note-hidden-${toolId}`;
  const [hidden, setHidden] = useState(() => localStorage.getItem(key) === "1");
  const showRef = useRef<HTMLButtonElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const moveFocus = useRef(false);
  useEffect(() => { setHidden(localStorage.getItem(key) === "1"); }, [key]);
  useEffect(() => {
    // keyboard users land on whatever replaced the note, not on <body>
    if (!moveFocus.current) return;
    moveFocus.current = false;
    (hidden ? showRef.current : boxRef.current)?.focus();
  }, [hidden]);
  // "What is GATT? It is …" -> the question doubles as the note's title and the show-again link
  const q = text.match(/^(.{3,60}?\?)\s+(.+)$/s);
  const title = q ? q[1] : "About this tool";
  const body = q ? q[2] : text;
  const set = (h: boolean) => {
    if (h) localStorage.setItem(key, "1"); else localStorage.removeItem(key);
    moveFocus.current = true;
    setHidden(h);
  };
  if (hidden) return (
    <button ref={showRef} type="button" className="linkbtn toolnote-show" onClick={() => set(false)} title="Show this note again">
      <Icon name="info" size={16} /> {title}
    </button>
  );
  return (
    <div ref={boxRef} className="toolnote" role="note" aria-label={title} tabIndex={-1}
      onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); e.preventDefault(); set(true); } }}>
      <Icon name="info" size={16} />
      <span className="grow">{q ? <><b>{title}</b> {body}</> : body}</span>
      <button type="button" className="iconbtn sm toolnote-x" title="Close this note (Esc)" aria-label={`Close note: ${title}`} onClick={() => set(true)}>
        <Icon name="x" size={16} />
      </button>
    </div>
  );
}

export function FieldInput({ f, value, set }: { f: ToolField; value: any; set: (v: any) => void }) {
  const [show, setShow] = useState(false);
  if (f.type === "bool") return (
    <label className="check"><input type="checkbox" checked={!!value} onChange={(e) => set(e.target.checked)} />
      <span>{f.label}{f.help && <><br /><small className="muted">{f.help}</small></>}</span></label>
  );
  return (
    <label className="field">
      <span>{f.label}</span>
      {f.type === "select" && f.options_from ? (
        <LiveSelect from={f.options_from} value={value} set={set} />
      ) : f.type === "folder" ? (
        <FolderInput value={value} set={set} title={f.label} placeholder={f.placeholder} required={f.required} />
      ) : f.type === "select" ? (
        <select className="input" value={value} onChange={(e) => set(e.target.value)}>
          {f.options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
      ) : f.type === "password" ? (
        <span className="pw">
          <input className="input" type={show ? "text" : "password"} value={value} autoComplete="off" onChange={(e) => set(e.target.value)} />
          <button type="button" aria-label={show ? "Hide password" : "Show password"} onClick={() => setShow(!show)}><Icon name={show ? "eyeoff" : "eye"} size={16} /></button>
        </span>
      ) : f.type === "multiline" ? (
        <textarea className="input mono" rows={3} value={value} required={f.required} placeholder={f.placeholder}
          spellCheck={false} onChange={(e) => set(e.target.value)} style={{ resize: "vertical", fontSize: "var(--fs-caption)" }} />
      ) : (
        <input className="input" type={f.type === "int" ? "number" : "text"} value={value} required={f.required}
          placeholder={f.placeholder} onChange={(e) => set(e.target.value)} />
      )}
      {f.help && <small>{f.help}</small>}
    </label>
  );
}
