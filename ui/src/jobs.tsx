import { ReactNode, useEffect, useState, useSyncExternalStore } from "react";
import { api, Job, onEvent, post } from "./api";
import { Icon } from "./icons";
import { ctxMenu, MenuEntry } from "./menu";

/* Every job that is running, wherever it was started, with its latest progress. One store for the whole app,
 * fed by the engine's job and progress events, so any button, the status bar and the toasts all agree.
 *
 * - startJob(tool, params) starts a run and puts it in the store straight away (the button flips before the
 *   engine's first event arrives). Runs started this way get a toast when they finish, unless that run or its
 *   tool page is already on screen.
 * - useRunning(tool) / useLive(id) read the store; RunButton shows the state on the button that started it. */

export interface Progress { done: number; total: number; text: string }
export interface Live { job: Job; progress: Progress | null; mine: boolean }
export interface Finished { job: Job; mine: boolean }

let live = new Map<string, Live>();
let snapshot: Live[] = [];
const subs = new Set<() => void>();
const finishSubs = new Set<(f: Finished) => void>();
const startSubs = new Set<(j: Job) => void>();
const mineIds = new Set<string>();
const ended = new Map<string, Job>(); // finished runs, for ones that end before startJob hears back
let started = false;

function publish() {
  snapshot = [...live.values()].sort((a, b) => b.job.started - a.job.started);
  subs.forEach((f) => f());
}

function upsert(job: Job, progress?: Progress | null) {
  const cur = live.get(job.id);
  live.set(job.id, { job: { ...(cur?.job || {}), ...job }, progress: progress !== undefined ? progress : cur?.progress ?? null, mine: mineIds.has(job.id) });
  publish();
}

function reload() {
  api<Job[]>("/api/jobs").then((jobs) => {
    // only what the engine is running right now: a saved "running" status alone can be a leftover of an engine that stopped mid-run
    const running = jobs.filter((j) => j.running);
    const next = new Map<string, Live>();
    running.forEach((j) => next.set(j.id, { job: j, progress: live.get(j.id)?.progress ?? null, mine: mineIds.has(j.id) }));
    live = next; publish();
    // the last progress of runs that were already going when the page opened
    running.filter((j) => !next.get(j.id)?.progress).forEach((j) => api<Job>(`/api/jobs/${j.id}`).then((full) => {
      const p = [...(full.events || [])].reverse().find((e) => e.kind === "progress")?.data;
      if (p && live.has(j.id)) upsert(live.get(j.id)!.job, p);
    }).catch(() => {}));
  }).catch(() => {});
}

function ensureStarted() {
  if (started) return;
  started = true;
  reload();
  onEvent((m) => {
    if (m.type === "hello") reload();
    if (m.type === "event" && m.event?.kind === "progress" && live.has(m.event.job_id)) upsert(live.get(m.event.job_id)!.job, m.event.data);
    if (m.type === "job" && m.job) {
      if (m.job.status === "running") { upsert(m.job); return; }
      const was = live.get(m.job.id);
      if (was) { live.delete(m.job.id); publish(); }
      if (was || mineIds.has(m.job.id)) finishSubs.forEach((f) => f({ job: { ...(was?.job || {}), ...m.job }, mine: mineIds.has(m.job.id) }));
      mineIds.delete(m.job.id);
      ended.set(m.job.id, m.job);
      if (ended.size > 50) ended.delete(ended.keys().next().value!);
    }
  });
}

function subscribe(f: () => void) { ensureStarted(); subs.add(f); return () => { subs.delete(f); }; }

/** Every running job, newest first. */
export function useLiveJobs(): Live[] { return useSyncExternalStore(subscribe, () => snapshot); }
/** The newest running job of a tool (optionally only ones whose settings match), or undefined. */
export function useRunning(tool: string, match?: (params: any) => boolean): Live | undefined {
  return useLiveJobs().find((l) => l.job.tool === tool && (!match || match(l.job.params || {})));
}
/** One job, while it runs. */
export function useLive(id: string | null | undefined): Live | undefined {
  return useLiveJobs().find((l) => l.job.id === id);
}
/** Percent done, or null when the tool hasn't said how far it is. */
export const pctOf = (p: Progress | null | undefined): number | null => (p && p.total > 0 ? Math.min(100, Math.round((p.done / p.total) * 100)) : null);

/** Start a run. It shows as running everywhere at once, and the person hears when it finishes.
 * announce=true also shows a "started" toast: use it where nothing else on screen changes (menus, palette). */
export async function startJob(tool: string, params: Record<string, any>, opts: { announce?: boolean } = {}): Promise<Job> {
  ensureStarted();
  const j = await post<Job>("/api/jobs", { tool, params });
  const done = ended.get(j.id);
  if (done) finishSubs.forEach((f) => f({ job: done, mine: true }));
  else { mineIds.add(j.id); upsert({ ...j, status: "running" }, null); }
  if (opts.announce) startSubs.forEach((f) => f(j));
  return j;
}

export function onJobFinished(f: (x: Finished) => void) { ensureStarted(); finishSubs.add(f); return () => { finishSubs.delete(f); }; }
export function onJobStarted(f: (j: Job) => void) { startSubs.add(f); return () => { startSubs.delete(f); }; }

export const stopJob = (id: string) => post(`/api/jobs/${id}/stop`, {}).catch(() => {});
export const cancelJob = (id: string) => post(`/api/jobs/${id}/cancel`, {}).catch(() => {});

/** Right-click menu for a running job (status bar, busy buttons). */
export function liveMenu(l: Live, name: string, stoppable?: boolean): MenuEntry[] {
  return [
    { icon: "jobs", label: "Watch progress", onClick: () => { location.hash = `#/jobs/${l.job.id}`; } },
    ...(stoppable ? [{ icon: "stop", label: "Stop and keep results", onClick: () => stopJob(l.job.id) }] : []),
    { icon: "x", label: `Cancel ${name.toLowerCase()}`, onClick: () => cancelJob(l.job.id) },
  ];
}

/** A button that starts a job and then shows that job on itself: a spinning icon, what it is doing, the percent
 * and a fill that grows left to right. Clicking it while it runs opens the run, right-click has Stop/Cancel.
 * `run` starts the job (usually via startJob); `live` is the job to show, from useRunning(). */
export function RunButton({ live: l, run, label, icon = "play", busy = "Running", phase, kind = "primary", sm, title, disabled, name, stoppable }: {
  live: Live | undefined; run: () => Promise<any> | void; label: ReactNode; icon?: string; busy?: string;
  /** turns progress into the word on the button and whether a percent means anything (e.g. "Finding names") */
  phase?: (p: Progress | null) => { text: string; pct: boolean };
  kind?: "primary" | "secondary" | "ghost"; sm?: boolean; title?: string; disabled?: boolean; name?: string; stoppable?: boolean;
}) {
  const [starting, setStarting] = useState(false);
  useEffect(() => { if (l) setStarting(false); }, [l]);
  const cls = `btn ${kind === "secondary" ? "" : kind} ${sm ? "sm" : ""} run-btn`;
  if (!l && !starting) {
    return (
      <button type="button" className={cls} disabled={disabled} title={title}
        onClick={async () => { setStarting(true); try { await run(); } finally { setTimeout(() => setStarting(false), 400); } }}>
        <Icon name={icon} size={16} />{label}
      </button>
    );
  }
  const p = l?.progress ?? null;
  const ph = phase ? phase(p) : { text: p?.text && p.text.length < 28 ? p.text : busy, pct: true };
  const pct = pctOf(p);
  const showPct = ph.pct && pct !== null;
  const what = name || (typeof label === "string" ? label : "this run");
  return (
    <button type="button" className={`${cls} running ${showPct ? "" : "indet"}`} aria-busy="true" aria-live="polite"
      title={`${ph.text}${p?.total ? `: ${p.done} of ${p.total}` : ""}${p?.text && p.text !== ph.text ? ` · ${p.text}` : ""}. Click to watch it${l ? "; right-click to stop" : ""}.`}
      onClick={() => { if (l) location.hash = `#/jobs/${l.job.id}`; }}
      {...ctxMenu(() => (l ? { label: what, items: liveMenu(l, what, stoppable) } : null))}>
      <span className="run-fill" style={showPct ? { width: `${pct}%` } : undefined} />
      <span className="run-spin" aria-hidden="true" />{ph.text}…{showPct && <span className="run-pct">{pct}%</span>}
    </button>
  );
}
