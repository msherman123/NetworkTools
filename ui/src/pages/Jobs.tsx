import { ClearHistoryButton, ConfirmDialog } from "../manage";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ago, api, clock, dedupeJobs, del, Job, onEvent } from "../api";
import { ctxMenu, MenuSpec } from "../menu";
import { download } from "../grid";
import { useApp } from "../App";
import { JobView, ResultsToolbar, statusChip } from "../jobview";
import { Skeleton } from "../shell";
import { useBackLayer } from "../nav";
import { Btn, Empty, PageHead, Search } from "../ui";

/** Run history as a log: filter by tool, status and text, open one run, or compare two runs of the same tool. */
export default function Jobs({ arg }: { arg?: string }) {
  const { go, tools, setTrail, runTool, toast } = useApp();
  const [deleting, setDeleting] = useState<Job | null>(null);
  const [raw, setRaw] = useState<Job[] | null>(null);
  const [tool, setTool] = useState("");
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [compare, setCompare] = useState<string[]>([]);
  const load = useCallback(() => { api<Job[]>("/api/jobs").then(setRaw).catch(() => setRaw([])); }, []);
  useEffect(() => { load(); return onEvent((m) => { if (m.type === "job" || m.type === "jobs_cleared") load(); }); }, [load]);

  const name = (id: string) => tools.find((t) => t.id === id)?.name || id.replace(/_/g, " ");
  const jobs = useMemo(() => dedupeJobs(raw || []), [raw]);
  const needle = q.trim().toLowerCase();
  const list = jobs.filter((j) => (!tool || j.tool === tool) && (!status || j.status === status)
    && (!needle || `${name(j.tool)} ${j.summary} ${j.error} ${paramsText(j.params)}`.toLowerCase().includes(needle)));
  const selected = arg || list[0]?.id;
  const selJob = jobs.find((j) => j.id === selected);
  useEffect(() => { setTrail(selJob && arg ? name(selJob.tool) : null); }, [selJob?.id, arg]); // eslint-disable-line react-hooks/exhaustive-deps

  useBackLayer(compare.length === 2, "Compare runs", () => setCompare([]));

  if (raw === null) return <Skeleton rows={6} />;
  const usedTools = [...new Set(jobs.map((j) => j.tool))];
  const toggleCompare = (j: Job) => setCompare((c) => c.includes(j.id) ? c.filter((x) => x !== j.id)
    : [...c.filter((x) => jobs.find((y) => y.id === x)?.tool === j.tool), j.id].slice(-2));
  const pair = compare.map((id) => jobs.find((j) => j.id === id)).filter(Boolean) as Job[];

  // right-click on a run
  const others = (j: Job) => jobs.filter((x) => x.tool === j.tool && x.id !== j.id);
  const runMenu = (j: Job): MenuSpec => ({ label: `${name(j.tool)} run options`, head: `${name(j.tool)} · ${clock(j.started)}`, width: 250, items: [
    { icon: "jobs", label: "Show results", onClick: () => { setCompare([]); go(`jobs/${j.id}`); } },
    { icon: "edit", label: "Open tool with these settings", onClick: () => runTool(j.tool, j.params || {}, false) },
    { icon: "play", label: "Run again", disabled: j.running || j.status === "running", onClick: () => runTool(j.tool, j.params || {}) },
    { icon: "columns", label: compare.includes(j.id) ? "Remove from compare" : "Compare with…", disabled: !others(j).length,
      title: others(j).length ? "Tick a second run of this tool to compare the two" : "There is no other run of this tool to compare with",
      onClick: () => toggleCompare(j) },
    "-",
    { icon: "download", label: "Export as JSON", onClick: () => api(`/api/jobs/${j.id}`)
      .then((full) => download(`${j.tool}-${new Date(j.started * 1000).toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`, JSON.stringify(full, null, 2), "application/json"))
      .catch((e) => toast(e.message, "bad")) },
    { icon: "copy", label: "Copy settings", disabled: !paramsText(j.params), onClick: () => { navigator.clipboard.writeText(paramsText(j.params)); toast("Copied the settings"); } },
    "-",
    { icon: "trash", label: "Delete run…", danger: true, disabled: j.running || j.status === "running", onClick: () => setDeleting(j) },
  ] });

  return (
    <div className="page">
      <PageHead title="Run history" sub="Every tool run, with its exact command, output and results.">
        {jobs.length > 0 && <ClearHistoryButton label="Clear all" sm={false} onDone={load} />}
      </PageHead>
      {jobs.length === 0 ? (
        <div className="card"><Empty icon="jobs" title="No runs yet">Runs from any tool, Investigate or Ctrl+K show up here.
          <div className="row" style={{ justifyContent: "center", marginTop: 16 }}><Btn kind="primary" onClick={() => go("tools")}>Open tools</Btn></div></Empty></div>
      ) : (
        <div className="splitview runlog">
          <div className="listpane">
            <div className="listpane-head" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <Search value={q} onChange={setQ} placeholder="Search target or result" />
              <div className="row" style={{ gap: 8 }}>
                <select className="input sm" value={tool} onChange={(e) => setTool(e.target.value)} aria-label="Filter by tool">
                  <option value="">All tools</option>{usedTools.map((t) => <option key={t} value={t}>{name(t)}</option>)}</select>
                <select className="input sm" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
                  <option value="">Any status</option><option value="running">Running</option><option value="done">Done</option><option value="failed">Failed</option><option value="cancelled">Cancelled</option></select>
              </div>
              <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{list.length === jobs.length ? `${jobs.length} runs` : `${list.length} of ${jobs.length} runs`} · tick two runs of one tool to compare them</div>
            </div>
            <div className="listpane-body">
              {list.length === 0 && <div className="muted" style={{ padding: 16 }}>No runs match.</div>}
              {list.map((j) => (
                <div key={j.id} className={`li runli ${j.id === selected && !pair.length ? "on" : ""}`} {...ctxMenu(() => runMenu(j))}>
                  <input type="checkbox" aria-label={`Compare this ${name(j.tool)} run`} checked={compare.includes(j.id)} onChange={() => toggleCompare(j)} />
                  <button type="button" className="grow li-main runcols" onClick={() => { setCompare([]); go(`jobs/${j.id}`); }}>
                    <b className="ellipsis">{name(j.tool)}</b>
                    <span className="muted nowrap rc-right" style={{ fontSize: "var(--fs-caption)" }} title={new Date(j.started * 1000).toLocaleString()}>{clock(j.started)}</span>
                    <small className="ellipsis muted">{j.summary || j.error || paramsText(j.params) || "Working…"}</small>
                    <span className="rc-right">{statusChip(j.status, j.running)}</span>
                  </button>
                </div>
              ))}
            </div>
          </div>
          <div className="detailpane">
            {pair.length === 2 ? (
              <>
                <div className="row"><h2 style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>Compare {name(pair[0].tool)} runs</h2><Btn sm icon="x" onClick={() => setCompare([])}>Close compare</Btn></div>
                <div className="compare">
                  {pair.map((j) => (
                    <section key={j.id} className="card" style={{ minWidth: 0 }}>
                      <div className="card-head"><h2>{ago(j.started)}</h2><span className="muted mono" style={{ fontSize: "var(--fs-caption)" }}>{paramsText(j.params)}</span></div>
                      <JobView jobId={j.id} />
                    </section>
                  ))}
                </div>
              </>
            ) : selJob ? (
              <section className="card" style={{ minWidth: 0 }}>
                <div className="card-head"><span className="stack"><h2>{name(selJob.tool)}</h2><span className="muted mono" style={{ fontSize: "var(--fs-caption)" }}>{paramsText(selJob.params)}</span></span>
                  <span className="row" style={{ gap: 8 }}>
                    <Btn sm onClick={() => go(`tools/${selJob.tool}`)}>Open tool</Btn>
                    <ResultsToolbar jobId={selJob.id} tool={{ id: selJob.tool, name: name(selJob.tool) }} />
                  </span></div>
                <JobView jobId={selJob.id} />
              </section>
            ) : <Empty icon="jobs" title="Pick a run">Choose a run on the left to see its results.</Empty>}
          </div>
        </div>
      )}
      {deleting && <ConfirmDialog title={`Delete this ${name(deleting.tool)} run?`} confirm="Delete" onClose={() => setDeleting(null)}
        onConfirm={async () => { await del(`/api/jobs/${deleting.id}`); if (arg === deleting.id) go("jobs"); setCompare((c) => c.filter((x) => x !== deleting.id)); load(); }}>
        Its results and output are removed from Run history. Other runs are kept.
      </ConfirmDialog>}
    </div>
  );
}

function paramsText(p: any): string {
  return Object.entries(p || {}).filter(([, v]) => v !== "" && v !== false && v !== null).map(([k, v]) => `${k}=${v}`).join("  ");
}
