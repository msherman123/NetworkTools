import { ReactNode, useMemo, useState } from "react";
import { DataGrid } from "./grid";
import { post } from "./api";
import { useApp } from "./App";
import { Btn, Chip, FilterChip, Search, Tabs, firstTab } from "./ui";
import { BackupsDialog, ManageButtons, ManageDialog, REMOVE, itemKey, useDone } from "./manage";

// ---- shared bits ------------------------------------------------------------------------------------------------
type Col = { key: string; label: string; render?: (r: any) => ReactNode; cls?: string; text?: (r: any) => string };

const when = (s: string | null | undefined) => (s ? new Date(s).toLocaleString() : "—");
const cellText = (c: Col, r: any) => (c.text ? c.text(r) : r[c.key] == null ? "" : typeof r[c.key] === "object" ? JSON.stringify(r[c.key]) : String(r[c.key]));

function save(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function exportCsv(name: string, cols: Col[], rows: any[]) {
  const q = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  const lines = [cols.map((c) => q(c.label)).join(","), ...rows.map((r) => cols.map((c) => q(cellText(c, r))).join(","))];
  save(name, "﻿" + lines.join("\r\n"), "text/csv");
}

const stamp = () => new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");

function Flags({ flags }: { flags: any[] }) {
  if (!flags?.length) return null;
  return <span className="row wrap" style={{ gap: 4 }}>{flags.map((f: any) => <span key={f.short} title={f.text}><Chip sm tone={f.tone}>{f.short}</Chip></span>)}</span>;
}

/** The artifact tables use the shared grid: sort, choose columns, export, and the ⋯ menu on addresses. */
function Table({ id, cols, rows, empty, rowClass, detail }: {
  id: string; cols: Col[]; rows: any[]; empty: string; rowClass?: (r: any) => string; detail?: (r: any) => ReactNode;
}) {
  return <DataGrid id={`art-${id}`} rows={rows} empty={empty} rowClass={rowClass} detail={detail}
    cols={cols.map((c) => ({ key: c.key, label: c.label, render: c.render, value: (r: any) => cellText(c, r), num: c.cls?.includes("num"), mono: c.cls?.includes("mono"),
      addr: /^(ip|source_ip|address|remote)$/.test(c.key) ? "ip" : false }))} />;
}

const matches = (q: string) => {
  const n = q.trim().toLowerCase();
  return (o: any) => !n || JSON.stringify(o).toLowerCase().includes(n);
};

// ---- Windows artifacts -------------------------------------------------------------------------------------------
const small = (s: string) => <span className="mono" style={{ fontSize: "var(--fs-caption)", wordBreak: "break-all" }}>{s}</span>;
const levelTone = (l: string) => (/crit|error/i.test(l) ? "bad" : /warn/i.test(l) ? "warn" : "neutral");

const SECTIONS: { key: string; label: string; cols: Col[]; empty: string; warn?: (r: any) => boolean }[] = [
  { key: "events", label: "Event log", empty: "No matching events in this time range.", cols: [
    { key: "time", label: "Time", cls: "nowrap", render: (r) => when(r.time), text: (r) => r.time },
    { key: "level", label: "Level", render: (r) => <Chip sm tone={levelTone(r.level) as any}>{r.level || "—"}</Chip> },
    { key: "log", label: "Log" }, { key: "source", label: "Source" }, { key: "id", label: "ID", cls: "num" },
    { key: "message", label: "Message", render: (r) => <span title={r.message} style={{ fontSize: "var(--fs-caption)" }}>{r.message}</span> }] },
  { key: "logons", label: "Sign-ins", empty: "No sign-in events in this time range.", warn: (r) => !r.ok, cols: [
    { key: "time", label: "Time", cls: "nowrap", render: (r) => when(r.time), text: (r) => r.time },
    { key: "event", label: "What", render: (r) => <Chip sm tone={r.ok ? "ok" : "bad"}>{r.event}</Chip> },
    { key: "user", label: "Account" }, { key: "logon_type", label: "How" },
    { key: "source_ip", label: "From", render: (r) => r.source_ip || r.workstation || <span className="muted">—</span> },
    { key: "reason", label: "Why refused" }, { key: "process", label: "Program", render: (r) => r.process ? <span className="mono" style={{ fontSize: "var(--fs-caption)" }} title={r.process}>{r.process.split("\\").pop()}</span> : <span className="muted">—</span> }] },
  { key: "users", label: "Local accounts", empty: "No local accounts found.", cols: [
    { key: "name", label: "Account" }, { key: "enabled", label: "Enabled", render: (r) => <Chip sm tone={r.enabled ? "ok" : "neutral"}>{r.enabled ? "Yes" : "No"}</Chip>, text: (r) => (r.enabled ? "Yes" : "No") },
    { key: "last_logon", label: "Last sign-in", render: (r) => when(r.last_logon), text: (r) => r.last_logon || "" },
    { key: "password_set", label: "Password set", render: (r) => when(r.password_set), text: (r) => r.password_set || "" },
    { key: "description", label: "Description" }] },
  { key: "services", label: "Services", empty: "No services.", warn: (r) => r.flags?.length > 0, cols: [
    { key: "display", label: "Service", render: (r) => <span>{r.display}<br /><small className="muted">{r.name}</small></span> },
    { key: "state", label: "State", render: (r) => <Chip sm tone={r.state === "Running" ? "ok" : "neutral"}>{r.state}</Chip> },
    { key: "start", label: "Starts" }, { key: "account", label: "Runs as" },
    { key: "path", label: "Program", render: (r) => <span>{small(r.path)} <Flags flags={r.flags} /></span> },
    { key: "pid", label: "PID", cls: "num" }] },
  { key: "tasks", label: "Scheduled tasks", empty: "No scheduled tasks.", warn: (r) => r.flags?.length > 0, cols: [
    { key: "name", label: "Task", render: (r) => <span>{r.name}<br /><small className="muted">{r.path}</small></span>, text: (r) => r.path + r.name },
    { key: "state", label: "State", render: (r) => <Chip sm tone={r.state === "Disabled" ? "neutral" : "ok"}>{r.state}</Chip> },
    { key: "triggers", label: "When" }, { key: "run_as", label: "Runs as" },
    { key: "action", label: "Runs", render: (r) => <span>{small(r.action)} <Flags flags={r.flags} /></span> },
    { key: "last_run", label: "Last run", cls: "nowrap", render: (r) => <span>{when(r.last_run)}{r.last_result && r.last_result !== "OK" && <><br /><small className="muted">result {r.last_result}</small></>}</span>, text: (r) => r.last_run || "" },
    { key: "next_run", label: "Next run", cls: "nowrap", render: (r) => when(r.next_run), text: (r) => r.next_run || "" }] },
  { key: "startup", label: "Startup items", empty: "Nothing starts at sign-in.", warn: (r) => r.flags?.length > 0, cols: [
    { key: "name", label: "Name" }, { key: "command", label: "Command", render: (r) => <span>{small(r.command)} <Flags flags={r.flags} /></span> },
    { key: "location", label: "From" }, { key: "user", label: "User" }] },
  { key: "software", label: "Installed software", empty: "No programs listed.", warn: (r) => r.flags?.length > 0, cols: [
    { key: "name", label: "Program", render: (r) => <span>{r.name} <Flags flags={r.flags} /></span> }, { key: "version", label: "Version" }, { key: "publisher", label: "Publisher" },
    { key: "installed", label: "Installed", cls: "nowrap" }, { key: "size_mb", label: "Size (MB)", cls: "num" }, { key: "scope", label: "For" }] },
];

const doneCol = (done: Record<string, string>): Col => ({ key: "_done", label: "Status", text: (r) => (r.manage?.item && done[itemKey(r.manage.item)]) || (r.broken ? "Broken" : ""),
  render: (r) => { const m = r.manage?.item && done[itemKey(r.manage.item)]; return m ? <Chip sm tone="ok" icon="check">Changed</Chip> : r.broken ? <Chip sm tone="warn">Broken</Chip> : null; } });

const MANAGED = new Set(["services", "tasks", "startup", "software"]);

/** Clean-up buttons shown in a row's details, plus anything worth reading there. */
function RowManage({ r, done, mark }: { r: any; done: Record<string, string>; mark: (it: any, msg: string) => void }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8, padding: "8px 2px", fontSize: "var(--fs-body)" }}>
      {r.description && <div className="muted">{r.description}</div>}
      {r.flags?.length > 0 && <ul style={{ margin: 0, paddingLeft: 20 }}>{r.flags.map((f: any) => <li key={f.short}><b>{f.short}:</b> {f.text}</li>)}</ul>}
      {r.manage?.item ? <ManageButtons m={r.manage} done={done[itemKey(r.manage.item)]} onDone={mark} />
        : <span className="muted">This one can't be changed from NetworkTools.</span>}
    </div>);
}

export function ArtifactsView({ d }: { d: any }) {
  const present = SECTIONS.filter((s) => Array.isArray(d[s.key]));
  const { done, mark } = useDone();
  const [bulk, setBulk] = useState(false);
  const [backups, setBackups] = useState(false);
  const [tab, setTab] = useState(() => firstTab("windows-artifacts", present.map((s) => s.key)) || "events");
  const [q, setQ] = useState("");
  const [onlyFlagged, setOnlyFlagged] = useState(false);
  const sec = present.find((s) => s.key === tab) || present[0];
  if (!sec) return null;
  const all: any[] = d[sec.key];
  const rows = all.filter(matches(q)).filter((r) => !onlyFlagged || !sec.warn || sec.warn(r));
  const flaggedCount = sec.warn ? all.filter(sec.warn).length : 0;
  const managed = MANAGED.has(sec.key);
  const broken = managed ? all.filter((r) => r.broken && r.manage?.item && !done[itemKey(r.manage.item)]) : [];
  const s = d.logon_summary;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {d.notes?.map((n: string) => <div key={n} className="banner accent"><span className="grow">{n}</span></div>)}
      <Tabs label="Artifacts" reorderKey="windows-artifacts" className="" value={sec.key} onChange={(k) => { setTab(k); setOnlyFlagged(false); }}
        items={present.map((x) => ({ id: x.key, label: x.label, count: d[x.key].length.toLocaleString() }))} />
      {sec.key === "logons" && s && d.admin && (
        <>
          <div className="statrow">
            <div><b>{s.succeeded}</b><small>sign-ins</small></div>
            <div><b style={{ color: s.failed ? "var(--bad)" : undefined }}>{s.failed}</b><small>failed sign-ins</small></div>
            <div><b>{s.remote}</b><small>Remote Desktop</small></div>
            <div><b style={{ color: s.lockouts ? "var(--bad)" : undefined }}>{s.lockouts}</b><small>lockouts</small></div>
          </div>
          {s.failed_groups.length > 0 && (
            <div>
              <div className="label">Failed sign-ins by source</div>
              <Table id="logon-sources" empty="" cols={[
                { key: "source", label: "From" }, { key: "account", label: "Account tried" }, { key: "count", label: "Tries", cls: "num" },
                { key: "first", label: "First", cls: "nowrap", render: (r) => when(r.first) }, { key: "last", label: "Last", cls: "nowrap", render: (r) => when(r.last) },
                { key: "reasons", label: "Why", render: (r) => <span>{r.reasons} {r.suspicious && <Chip sm tone="bad">Looks like password guessing</Chip>}</span> }]}
                rows={s.failed_groups} rowClass={(r) => (r.suspicious ? "warnrow" : "")} />
            </div>)}
        </>)}
      <div className="row wrap" style={{ gap: 12 }}>
        <Search value={q} onChange={setQ} placeholder={`Filter ${sec.label.toLowerCase()}`} />
        {sec.warn && <FilterChip label="All" on={!onlyFlagged && !q} count={all.length} onClick={() => { setOnlyFlagged(false); setQ(""); }} />}
        {(onlyFlagged || q) && <Btn sm kind="ghost" icon="x" onClick={() => { setOnlyFlagged(false); setQ(""); }}>Clear filters</Btn>}
        {sec.warn && <FilterChip label="Only flagged" icon="alert" on={onlyFlagged} count={flaggedCount} onClick={() => setOnlyFlagged(!onlyFlagged)} />}
        {broken.length > 0 && <Btn sm kind="danger" icon="trash" onClick={() => setBulk(true)}
          title="Broken or failed items: missing files, failed services and tasks, leftover program entries">Clean up broken ({broken.length})</Btn>}
        {managed && <Btn sm kind="ghost" icon="history" onClick={() => setBackups(true)}>Backups and undo</Btn>}
        <span style={{ marginLeft: "auto" }} className="row">
          <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{rows.length.toLocaleString()} of {all.length.toLocaleString()}</span>
          <Btn sm icon="download" onClick={() => exportCsv(`${sec.key}-${stamp()}.csv`, sec.cols, rows)} title="The rows shown, as a spreadsheet">Export CSV</Btn>
          <Btn sm icon="download" onClick={() => save(`windows-artifacts-${stamp()}.json`, JSON.stringify(d, null, 2), "application/json")} title="Every section, as JSON">Export all (JSON)</Btn>
        </span>
      </div>
      {managed && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: -4 }}>Click a row for actions (start, stop, disable, delete, uninstall). Every change is confirmed first, and removals are backed up.</div>}
      <Table key={sec.key} id={sec.key} cols={managed ? [...sec.cols, doneCol(done)] : sec.cols} rows={rows} empty={q || onlyFlagged ? "Nothing matches the filter." : sec.empty}
        rowClass={(r) => (sec.warn?.(r) && sec.key !== "logons" ? "warnrow" : "")}
        detail={managed ? (r) => <RowManage r={r} done={done} mark={mark} /> : undefined} />
      {bulk && <ManageDialog title="Clean up" entries={broken.map((r) => ({ item: r.manage.item, action: REMOVE[r.manage.item.kind] }))}
        onClose={() => setBulk(false)} onDone={(it, r) => r.ok && mark(it, r.message)} />}
      {backups && <BackupsDialog onClose={() => setBackups(false)} />}
    </div>
  );
}

// ---- persistence (autoruns) --------------------------------------------------------------------------------------
const VERDICT: Record<string, { tone: "ok" | "warn" | "bad"; label: string }> = {
  bad: { tone: "bad", label: "Suspicious" }, warn: { tone: "warn", label: "Check" }, ok: { tone: "ok", label: "OK" } };

const sigText = (e: any) => {
  if (!e.file) return "—";
  if (e.missing) return "File missing";
  const s = (e.sig_status || "").toLowerCase();
  if (s === "valid") return e.signer || "Signed";
  if (s === "notsigned") return "Not signed";
  return e.sig_status || "Not checked";
};

const AUTO_COLS: Col[] = [
  { key: "verdict", label: "", render: (e) => <Chip sm tone={VERDICT[e.verdict].tone}>{VERDICT[e.verdict].label}</Chip>, text: (e) => VERDICT[e.verdict].label },
  { key: "name", label: "Entry", render: (e) => <span>{e.name}{e.new && <> <Chip sm tone="accent">New</Chip></>}{!e.enabled && <> <Chip sm>Disabled</Chip></>}{e.broken && <> <Chip sm tone="warn">Broken</Chip></>}<br /><small className="muted">{e.category}</small></span> },
  { key: "command", label: "Runs", render: (e) => <span>{small(e.file || e.command)}{e.company && <><br /><small className="muted">{e.company}{e.product && e.product !== e.company ? ` · ${e.product}` : ""}</small></>}</span>, text: (e) => e.command },
  { key: "signer", label: "Signed by", render: (e) => {
    const t = sigText(e); const s = (e.sig_status || "").toLowerCase();
    return <span style={{ color: s === "valid" ? undefined : e.file ? "var(--warn)" : undefined }}>{t}</span>; }, text: (e) => sigText(e) },
  { key: "flags", label: "Why", render: (e) => <Flags flags={e.flags} />, text: (e) => e.flags.map((f: any) => f.short).join("; ") },
];
const CSV_EXTRA: Col[] = [{ key: "category", label: "Category" }, { key: "location", label: "Location" }, { key: "file", label: "File" },
  { key: "sha256", label: "SHA-256" }, { key: "enabled", label: "Enabled" }];

export function AutorunsView({ r }: { r: any }) {
  const [onlyNew, setOnlyNew] = useState(false);
  const [unsigned, setUnsigned] = useState(false);
  const { toast } = useApp();
  const [q, setQ] = useState("");
  const [cat, setCat] = useState("");
  const [only, setOnly] = useState(false);
  const [onlyBroken, setOnlyBroken] = useState(false);
  const { done, mark } = useDone();
  const [bulk, setBulk] = useState(false);
  const [backups, setBackups] = useState(false);
  const isDone = (e: any) => !!(e.manage?.item && done[itemKey(e.manage.item)]);
  const broken = r.entries.filter((e: any) => e.broken);
  const clearAll = () => { setCat(""); setOnly(false); setOnlyBroken(false); setOnlyNew(false); setUnsigned(false); setQ(""); };
  const isUnsigned = (e: any) => !!e.file && (e.sig_status || "").toLowerCase() !== "valid";
  const cleanable = broken.filter((e: any) => e.manage?.item && !isDone(e));
  const s = r.summary;
  const cats = useMemo(() => {
    const m: Record<string, number> = {};
    r.entries.forEach((e: any) => { m[e.category] = (m[e.category] || 0) + 1; });
    return Object.entries(m).sort((a, b) => b[1] - a[1]);
  }, [r]);
  const rows = r.entries.filter(matches(q)).filter((e: any) => (!cat || e.category === cat) && (!only || e.verdict !== "ok") && (!onlyBroken || e.broken) && (!onlyNew || e.new) && (!unsigned || isUnsigned(e)));
  const reveal = (path: string) => post("/api/reveal", { path }).catch((e) => toast(e.message, "bad"));
  const copy = (t: string) => navigator.clipboard.writeText(t).then(() => toast("Copied"));
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {!r.admin && <div className="banner accent"><span className="grow">Running without administrator rights: WMI subscriptions and a few protected files can't be read. Start NetworkTools as administrator for the complete list.</span></div>}
      <div className="statrow">
        <div><b>{s.total}</b><small>things start automatically</small></div>
        <div><b style={{ color: s.bad ? "var(--bad)" : undefined }}>{s.bad}</b><small>look suspicious</small></div>
        <div><b style={{ color: s.warn ? "var(--warn)" : undefined }}>{s.warn}</b><small>worth a look</small></div>
        <div><b>{s.unsigned}</b><small>unsigned files</small></div>
        <div><b style={{ color: s.broken ? "var(--warn)" : undefined }}>{s.broken ?? s.missing}</b><small>broken or failed</small></div>
        {s.new !== undefined && <div><b style={{ color: s.new ? "var(--accent)" : undefined }}>{s.first_scan ? "—" : s.new}</b><small>{s.first_scan ? "first scan: remembered for next time" : "new since the last scan"}</small></div>}
        <div><b>{s.hidden_microsoft}</b><small>Microsoft entries hidden</small></div>
      </div>
      <div className="row wrap" style={{ gap: 8 }}>
        <FilterChip label="All" on={!cat && !only && !onlyBroken && !onlyNew && !unsigned && !q} count={r.entries.length} onClick={clearAll} />
        {cats.map(([c, n]) => <FilterChip key={c} label={c} on={cat === c} count={n} onClick={() => setCat(cat === c ? "" : c)} />)}
      </div>
      <div className="row wrap" style={{ gap: 12 }}>
        <Search value={q} onChange={setQ} placeholder="Filter by name, path, signer, hash" />
        <FilterChip label="Only flagged" icon="alert" on={only} count={s.bad + s.warn} onClick={() => setOnly(!only)} />
        <FilterChip label="Only broken" icon="alert" on={onlyBroken} count={broken.length} onClick={() => setOnlyBroken(!onlyBroken)} />
        {!s.first_scan && s.new !== undefined && <FilterChip label="New since last scan" icon="star" on={onlyNew} count={s.new} onClick={() => setOnlyNew(!onlyNew)} />}
        <FilterChip label="Not signed" icon="shield" on={unsigned} count={r.entries.filter(isUnsigned).length} onClick={() => setUnsigned(!unsigned)} />
        {(cat || only || onlyBroken || onlyNew || unsigned || q) && <Btn sm kind="ghost" icon="x" onClick={clearAll}>Clear filters</Btn>}
        {cleanable.length > 0 && <Btn sm kind="danger" icon="trash" onClick={() => setBulk(true)}
          title="Entries whose file is missing, services that failed to start, tasks whose last run failed">Clean up broken ({cleanable.length})</Btn>}
        <Btn sm kind="ghost" icon="history" onClick={() => setBackups(true)}>Backups and undo</Btn>
        <span style={{ marginLeft: "auto" }} className="row">
          <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{rows.length} shown · click a row for details</span>
          <Btn sm icon="download" onClick={() => exportCsv(`autoruns-${stamp()}.csv`, [...AUTO_COLS, ...CSV_EXTRA], rows)}>Export CSV</Btn>
          <Btn sm icon="download" onClick={() => save(`autoruns-${stamp()}.json`, JSON.stringify(r, null, 2), "application/json")}>Export JSON</Btn>
        </span>
      </div>
      <Table id="autoruns" cols={AUTO_COLS} rows={rows} empty={q || cat || only ? "Nothing matches the filter." : "Nothing to show."}
        rowClass={(e) => (e.verdict === "bad" ? "warnrow" : "")}
        detail={(e) => (
          <div style={{ display: "grid", gridTemplateColumns: "140px 1fr", gap: "8px 16px", fontSize: "var(--fs-body)", padding: "8px 2px" }}>
            <span className="muted">Command</span>{small(e.command)}
            <span className="muted">Where it's set</span>{small(e.location)}
            {e.target && <><span className="muted">Host program</span>{small(e.image)}</>}
            <span className="muted">File checked</span><span>{e.file ? small(e.file) : "—"}</span>
            <span className="muted">Signature</span><span>{e.sig_status || "—"}{e.signer && ` · ${e.signer}`}{e.os_file && " · part of Windows"}</span>
            {e.version && <><span className="muted">Version</span><span>{e.version}</span></>}
            <span className="muted">SHA-256</span><span>{e.sha256 ? small(e.sha256) : r.hashes ? "—" : "Not worked out (turned off)"}</span>
            {e.flags.length > 0 && <><span className="muted">Why flagged</span>
              <ul style={{ margin: 0, paddingLeft: 20 }}>{e.flags.map((f: any) => <li key={f.short}><b>{f.short}:</b> {f.text}</li>)}</ul></>}
            <span className="muted">Clean up</span>
            <span>{e.manage?.note ? <ManageButtons m={e.manage} onDone={mark} />
              : e.manage?.item ? <ManageButtons m={e.manage} done={done[itemKey(e.manage.item)]} onDone={mark} />
              : <span className="muted">This entry can't be changed from NetworkTools.</span>}</span>
            <span />
            <span className="row wrap" style={{ gap: 8, marginTop: 4 }}>
              {e.file && !e.missing && <Btn sm icon="folder" onClick={() => reveal(e.file)}>Show file</Btn>}
              {e.sha256 && <Btn sm icon="copy" onClick={() => copy(e.sha256)}>Copy hash</Btn>}
              {e.sha256 && <a className="btn sm" href={`https://www.virustotal.com/gui/file/${e.sha256}`} target="_blank" rel="noreferrer"
                title="Looks the hash up on VirusTotal. Only the hash is sent, never the file.">Look up on VirusTotal</a>}
              <Btn sm icon="copy" onClick={() => copy(e.command)}>Copy command</Btn>
            </span>
          </div>)} />
      {bulk && <ManageDialog title="Clean up" entries={cleanable.map((e: any) => ({ item: e.manage.item, action: REMOVE[e.manage.item.kind] }))}
        onClose={() => setBulk(false)} onDone={(it, res) => res.ok && mark(it, res.message)} />}
      {backups && <BackupsDialog onClose={() => setBackups(false)} />}
    </div>
  );
}
