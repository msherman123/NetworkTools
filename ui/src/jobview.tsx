import { ArtifactsView, AutorunsView } from "./artifacts";
import { Fragment, useEffect, useRef, useState } from "react";
import { api, Job, JobEvent, onEvent, post } from "./api";
import { useApp } from "./App";
import { CaptureLive, CaptureView } from "./capture";
import { RouteView } from "./route";
import { PingView, SweepView } from "./ping";
import { PortsView } from "./ports";
import { DnsLeakView, DnsView } from "./dns";
import { WifiScanView, WifiView } from "./wifi";
import { BleView } from "./bluetooth";
import { HardeningView } from "./hardening";
import { CertAuditView, FirewallRulesView } from "./auditfix";
import { DrivesView, PartitionsView, RecoveredView, RecycleBinView, VersionsView } from "./recover";
import { SnmpView } from "./infra";
import { DhcpView } from "./dhcp";
import { Btn, Chip, Collapsible, ErrorBoundary, Signal } from "./ui";
import { NetSettingsView } from "./netsettings";
import { DataGrid, download, toCsv } from "./grid";
import { Icon } from "./icons";

/** Custom result views for tools that draw more than tables. Key = data key the tool emits. */
export const VIEWS: Record<string, (props: { value: any; jobId: string; running: boolean; tool?: string; params?: Record<string, any> }) => JSX.Element | null> = {
  capture: ({ value, jobId }) => <CaptureView r={value} jobId={jobId} />,
  capture_live: ({ value, running }) => (running ? <CaptureLive live={value} /> : null),
  route: ({ value }) => <RouteView r={value} />,
  ping: ({ value, running }) => <PingView d={value} running={running} />,
  ping_sweep: ({ value }) => <SweepView d={value} />,
  ports: ({ value }) => <PortsView d={value} />,
  dns: ({ value, tool, params }) => <DnsView d={value} tool={tool} params={params} />,
  dnsleak: ({ value }) => <DnsLeakView d={value} />,
  wifi: ({ value }) => <WifiView r={value} />,
  wifiscan: ({ value }) => <WifiScanView d={value} />,
  ble: ({ value, running }) => <BleView d={value} running={running} />,
  snmp: ({ value }) => <SnmpView d={value} />,
  dhcp: ({ value }) => <DhcpView d={value} />,
  artifacts: ({ value }) => <ArtifactsView d={value} />,
  autoruns: ({ value }) => <AutorunsView r={value} />,
  hardening: ({ value }) => <HardeningView d={value} />,
  fwrules: ({ value }) => <FirewallRulesView d={value} />,
  certaudit: ({ value }) => <CertAuditView d={value} />,
  drives: ({ value }) => <DrivesView d={value} />,
  recyclebin: ({ value }) => <RecycleBinView d={value} />,
  versions: ({ value }) => <VersionsView d={value} />,
  recovered: ({ value }) => <RecoveredView d={value} />,
  partitions: ({ value }) => <PartitionsView d={value} />,
  netsettings: ({ value }) => <NetSettingsView d={value} />,
};

/** Views that open with their own verdict line, so the plain "Done · summary" line above them is left out. */
const SPEAKS_FOR_ITSELF = new Set(["ping", "ping_sweep", "ports", "route", "dns"]);

export function statusChip(status: string, running?: boolean) {
  if (running || status === "running") return <Chip tone="accent">Running</Chip>;
  if (status === "done") return <Chip tone="ok" icon="check">Done</Chip>;
  if (status === "failed") return <Chip tone="bad">Failed</Chip>;
  return <Chip>{status[0].toUpperCase() + status.slice(1)}</Chip>;
}

/** A status word a tool put in a column marked kind "status" (OK, Check, Problem, Info, Open, Blocked). */
const STATUS_TONES: Record<string, "ok" | "warn" | "bad" | undefined> = { ok: "ok", open: "ok", check: "warn", warning: "warn", problem: "bad", blocked: "bad" };
function statusCell(v: any) {
  if (v === null || v === undefined || v === "") return <span className="muted">—</span>;
  const word = String(v);
  return <Chip sm tone={STATUS_TONES[word.split(" ")[0].toLowerCase()]}>{word}</Chip>;
}

/** Live view of one job: progress, console and result tables. */
export function JobView({ jobId }: { jobId: string }) {
  const [job, setJob] = useState<Job | null>(null);
  const [events, setEvents] = useState<JobEvent[]>([]);
  const [rawPref, setRawPref] = useState<boolean | null>(null);
  const consoleRef = useRef<HTMLPreElement>(null);
  const { tools } = useApp();

  useEffect(() => {
    let alive = true;
    setJob(null); setEvents([]); setRawPref(null);
    // Live events can arrive while the first load is in flight; merge so neither side overwrites the other.
    let latest: Partial<Job> | null = null;
    api<Job>(`/api/jobs/${jobId}`).then((j) => {
      if (!alive) return;
      setJob((cur) => ({ ...j, ...(latest || {}), ...(cur && cur.id === jobId ? cur : {}) } as Job));
      setEvents((ev) => { const ids = new Set((j.events || []).map((e) => e.id)); return [...(j.events || []), ...ev.filter((e) => !ids.has(e.id))].sort((a, b) => a.id - b.id); });
    });
    const off = onEvent((m) => {
      if (m.type === "event" && m.event.job_id === jobId) setEvents((ev) => ev.some((e) => e.id === m.event.id) ? ev : [...ev, m.event]);
      if (m.type === "job" && m.job.id === jobId) { latest = { ...(latest || {}), ...m.job }; setJob((j) => (j ? { ...j, ...m.job } : j)); }
    });
    return () => { alive = false; off(); };
  }, [jobId]);

  useEffect(() => { consoleRef.current?.scrollTo(0, consoleRef.current.scrollHeight); }, [events.length, rawPref]);

  if (!job) return <div className="skeleton-list" aria-busy="true"><span className="skel" /><span className="skel" /><span className="skel" /></div>;
  const running = job.status === "running";
  const progress = [...events].reverse().find((e) => e.kind === "progress")?.data;
  const lines = events.filter((e) => ["log", "command", "error"].includes(e.kind));
  // a tool sends a table again as rows arrive; show only the newest copy of each title, in first-seen order
  const byTitle = new Map<string, JobEvent>();
  events.forEach((e) => { if (e.kind === "table") byTitle.set(String(e.data.title), e); });
  // hidden tables are for exports only: a custom view already shows those rows
  const visible = [...byTitle.values()].filter((e) => !e.data.hidden);
  // tables a tool put in a group are detail: they fold into collapsible sections under the main results
  const tables = visible.filter((e) => !e.data.group);
  const groups = new Map<string, JobEvent[]>();
  visible.filter((e) => e.data.group).forEach((e) => groups.set(String(e.data.group), [...(groups.get(String(e.data.group)) || []), e]));
  const tool = tools.find((t) => t.id === job.tool);
  // newest value of each custom-view data key; a finished view hides its live one
  // only the tool's own view keys count, so another tool's data that happens to share a key is never drawn with it
  const ownView = (key: string) => !!tool?.view && (key === tool.view || key.startsWith(`${tool.view}_`));
  const views = new Map<string, any>();
  events.forEach((e) => { if (e.kind === "data" && VIEWS[e.data.key] && ownView(e.data.key)) views.set(e.data.key, e.data.value); });
  if (views.has("capture")) views.delete("capture_live");
  // Raw output folds away when the results are shown as tables or a view; it stays open for tools whose
  // output is the result, and opens by itself when a run fails without results.
  const hasResults = views.size > 0 || tables.length > 0;
  // a failure whose output is only the error message (already shown above) keeps the fold closed
  const realOutput = lines.some((e) => e.kind === "log");
  const rawOpen = rawPref ?? (!!tool?.raw_open || (!running && !hasResults && realOutput && (job.status === "failed" || !tool?.view)));
  const lastLine = [...lines].reverse().find((e) => e.kind !== "command");
  const renderTable = (t: JobEvent, titled: boolean) => isKeyValue(t.data) ? (
    <KeyValue key={String(t.data.title)} title={titled ? String(t.data.title) : ""} rows={t.data.rows} cols={t.data.columns} />
  ) : (
    <DataGrid key={String(t.data.title)} id={`${job.tool}-${String(t.data.title).replace(/ on .*| in .*/, "")}`} title={titled ? String(t.data.title) : undefined}
      live={t.data.live && running} search={t.data.rows.length > 12}
      cols={t.data.columns.map((c: any) => ({ key: c.key, label: c.label, mono: c.kind !== "status" && /ip|mac|bssid|address|port|value/.test(c.key),
        render: c.kind === "status" ? (r: any) => statusCell(r[c.key])
          : c.kind === "signal" ? (r: any) => <Signal value={r[c.key]} ble={/dbm/i.test(String(r[c.key] ?? ""))} /> : undefined }))}
      rows={t.data.rows} />
  );

  const ownVerdict = job.status === "done" && [...views.keys()].some((k) => SPEAKS_FOR_ITSELF.has(k));
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {(!ownVerdict || running) && <div className="row wrap">
        {statusChip(job.status)}
        <span className="dim">{job.summary || job.error || (running ? "Working…" : "")}</span>
        {running && <span style={{ marginLeft: "auto" }} className="row">
          {tool?.stoppable && <Btn sm icon="stop" onClick={() => post(`/api/jobs/${jobId}/stop`, {})} title="Finish now and keep the results">Stop</Btn>}
          <Btn sm kind="danger" icon="x" onClick={() => post(`/api/jobs/${jobId}/cancel`, {})} title="Abandon this run">Cancel</Btn></span>}
      </div>}
      {running && progress && (
        <div>
          {progress.total > 0 && <div className="bar"><div style={{ width: `${Math.round((progress.done / Math.max(1, progress.total)) * 100)}%` }} /></div>}
          <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 8 }}>{progress.total ? `${progress.done} of ${progress.total} · ` : ""}{progress.text}</div>
        </div>
      )}
      {[...views.entries()].map(([key, value]) => { const V = VIEWS[key]; return <ErrorBoundary key={key} label="These results"><V value={value} jobId={jobId} running={running} tool={job.tool} params={job.params} /></ErrorBoundary>; })}
      {/* key/value summaries (a response, a subnet) lead, side by side; full tables follow */}
      {tables.some((t) => isKeyValue(t.data)) && <div className="kv-row">{tables.filter((t) => isKeyValue(t.data)).map((t) => renderTable(t, true))}</div>}
      {tables.filter((t) => !isKeyValue(t.data)).map((t) => renderTable(t, true))}
      {groups.size > 0 && <DetailGroups tool={job.tool} groups={groups} render={renderTable} />}
      {lines.length > 0 && (
        <Collapsible variant="inline" title="Raw output" open={rawOpen} onToggle={setRawPref}
          hint={<>{lines.length.toLocaleString()} {lines.length === 1 ? "line" : "lines"}{!rawOpen && running && lastLine && <span className="mono raw-tail">{String(lastLine.data).split("\n")[0]}</span>}</>}>
          <pre className="console mono" ref={consoleRef}>
            {lines.map((e) => (
              <div key={e.id} className={e.kind === "command" ? "cmd" : e.kind === "error" ? "err" : ""}>
                {e.kind === "command" ? `> ${e.data}` : String(e.data)}
              </div>
            ))}
          </pre>
          {job.command && <div><Btn sm icon="copy" onClick={() => navigator.clipboard.writeText(job.command)}>Copy command</Btn></div>}
        </Collapsible>
      )}
    </div>
  );
}

/** A two-column Field/Value table (a subnet's details, say) reads better as a plain list than as a grid. */
const isKeyValue = (t: any) => t.columns?.length === 2 && t.columns[1].key === "value" && t.rows.length <= 40;
function KeyValue({ title, rows, cols }: { title: string; rows: any[]; cols: any[] }) {
  const k = cols[0].key;
  return (
    <section className="kv-block" aria-label={title || undefined}>
      {title && <h3 className="kv-title">{title}</h3>}
      <dl className="kv">{rows.map((r, i) => <Fragment key={i}><dt>{String(r[k] ?? "")}</dt><dd className="mono">{String(r.value ?? "—")}</dd></Fragment>)}</dl>
    </section>
  );
}

/** Grouped detail tables, each group a collapsible section (closed at first, remembered per tool). */
function DetailGroups({ tool, groups, render }: { tool: string; groups: Map<string, JobEvent[]>; render: (t: JobEvent, titled: boolean) => JSX.Element }) {
  const names = [...groups.keys()];
  const key = (g: string) => `nt-fold-${tool}-${g}`;
  const [open, setOpen] = useState<Record<string, boolean>>(() => Object.fromEntries(names.map((g) => [g, localStorage.getItem(key(g)) === "1"])));
  const set = (g: string, v: boolean) => { localStorage.setItem(key(g), v ? "1" : "0"); setOpen((o) => ({ ...o, [g]: v })); };
  const anyOpen = names.some((g) => open[g]);
  return (
    <div className="collapse-stack">
      {names.length > 1 && <div className="collapse-stack-head">Details
        <button type="button" className="linkbtn" onClick={() => names.forEach((g) => set(g, !anyOpen))}>{anyOpen ? "Collapse all" : "Expand all"}</button></div>}
      {names.map((g) => {
        const list = groups.get(g)!;
        const single = list.length === 1 && String(list[0].data.title) === g;
        const count = (t: JobEvent) => `${t.data.rows.length.toLocaleString()}`;
        const hint = single ? `${count(list[0])} ${list[0].data.rows.length === 1 ? "entry" : "entries"}`
          : list.map((t) => `${t.data.title} ${count(t)}`).join(" · ");
        return (
          <Collapsible key={g} title={g} hint={hint} open={!!open[g]} onToggle={(v) => set(g, v)}>
            {list.map((t) => render(t, !single))}
          </Collapsible>
        );
      })}
    </div>
  );
}

/** Export, copy, run again and clear, the same on every tool's results. */
export function ResultsToolbar({ jobId, tool, onRunAgain, onClear }: { jobId: string; tool: { id: string; name: string }; onRunAgain?: () => void; onClear?: () => void }) {
  const { toast } = useApp();
  const [menu, setMenu] = useState(false);
  const stamp = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
  const fetchJob = () => api<Job>(`/api/jobs/${jobId}`);
  const tablesOf = (j: Job) => {
    const m = new Map<string, any>();
    (j.events || []).forEach((e) => { if (e.kind === "table") m.set(String(e.data.title), e.data); });
    return [...m.values()];
  };
  const asJson = async () => {
    const j = await fetchJob();
    const data: Record<string, any> = {};
    (j.events || []).forEach((e) => { if (e.kind === "data") data[e.data.key] = e.data.value; });
    const out = { tool: j.tool, params: j.params, status: j.status, started: new Date(j.started * 1000).toISOString(), summary: j.summary,
      command: j.command, tables: tablesOf(j).map((t) => ({ title: t.title, rows: t.rows })), results: data };
    download(`${tool.id}-${stamp()}.json`, JSON.stringify(out, null, 2), "application/json");
  };
  const asCsv = async () => {
    const j = await fetchJob();
    const ts = tablesOf(j);
    if (!ts.length) { toast("This result has no table to export. Use JSON instead.", "bad"); return; }
    download(`${tool.id}-${stamp()}.csv`, ts.map((t) => (ts.length > 1 ? `${t.title}\r\n` : "") + toCsv(t.columns, t.rows)).join("\r\n\r\n"));
  };
  const copy = async () => {
    const j = await fetchJob();
    const text = [j.summary || j.error, ...tablesOf(j).map((t) => [t.title, t.columns.map((c: any) => c.label).join("\t"),
      ...t.rows.map((r: any) => t.columns.map((c: any) => String(r[c.key] ?? "")).join("\t"))].join("\n"))].filter(Boolean).join("\n\n");
    await navigator.clipboard.writeText(text);
    toast("Results copied");
  };
  return (
    <span className="row results-tools" style={{ gap: 8 }}>
      {onRunAgain && <Btn sm icon="refresh" onClick={onRunAgain} title="Run again with the same settings">Run again</Btn>}
      <span className="chooser-wrap">
        <Btn sm icon="download" onClick={() => setMenu(!menu)}>Export</Btn>
        {menu && <div className="popover chooser" onMouseLeave={() => setMenu(false)}>
          <button type="button" className="menuitem" onClick={() => { setMenu(false); asCsv(); }}><Icon name="file" size={16} />CSV (tables)</button>
          <button type="button" className="menuitem" onClick={() => { setMenu(false); asJson(); }}><Icon name="file" size={16} />JSON (everything)</button>
        </div>}
      </span>
      <button type="button" className="iconbtn sm" title="Copy results" aria-label="Copy results" onClick={copy}><Icon name="copy" size={16} /></button>
      <a className="iconbtn sm" href={`#/jobs/${jobId}`} title="Open in Run history" aria-label="Open in Run history"><Icon name="external" size={16} /></a>
      {onClear && <Btn sm icon="x" onClick={onClear} title="Clear these results from the page. Run history keeps the run.">Clear results</Btn>}
    </span>
  );
}
