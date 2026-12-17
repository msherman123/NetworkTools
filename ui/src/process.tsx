import { useEffect, useState } from "react";
import { api, post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { Btn, Chip, useDialog } from "./ui";

export interface ProcInfo {
  pid: number; name: string; exe: string; cmdline: string[]; cmdline_text: string; cwd: string; user: string; started: number | null;
  parent: string | null; parent_pid: number | null; core_services: string[]; children: { pid: number; name: string }[]; status: string; memory_mb: number; threads: number | null;
  connections: number | null; services: { name: string; display_name: string; status: string; start_type: string }[];
  is_service: boolean; admin: boolean; needs_admin: boolean; critical: boolean; is_self: boolean; can_act: boolean;
  can_restart: boolean; warnings: string[]; plans: { terminate: string[]; restart: string[] };
}

export type ProcAction = "terminate" | "restart";
export interface ProcResult { ok: boolean; message: string; commands?: string[]; new_pid?: number | null; ended_id?: string | null }

/** A process this app ended, which can be started again with the same command line (or its services started). */
export interface Ended { id: string; name: string; pid: number; user: string; ended: number; cwd: string; services: string[];
  command: string; steps: string[]; note: string }

/** Details of one process, read fresh from the engine. */
export function useProcess(pid: number | null | undefined) {
  const [info, setInfo] = useState<ProcInfo | null>(null);
  const [err, setErr] = useState("");
  const [n, setN] = useState(0);
  useEffect(() => {
    setInfo(null); setErr("");
    if (!pid) return;
    let alive = true;
    api<ProcInfo>(`/api/processes/${pid}`).then((d) => alive && setInfo(d)).catch((e) => alive && setErr(e.message));
    return () => { alive = false; };
  }, [pid, n]);
  return { info, err, reload: () => setN((x) => x + 1) };
}

/** Process details for the Connections detail pane. End and Restart sit in the pane's header. */
export function ProcessDetails({ pid, onPick }: { pid: number | null; onPick?: (pid: number) => void }) {
  const { info, err, reload } = useProcess(pid);
  if (!pid) return <div className="muted">No process is linked to this entry.</div>;
  if (err) return <div className="banner bad"><span className="grow">{err}</span><Btn sm icon="refresh" onClick={reload}>Retry</Btn></div>;
  if (!info) return <div className="muted">Reading process…</div>;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <dl className="kv">
        <dt>Path</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{info.exe || "—"}</dd>
        <dt>User</dt><dd>{info.user || <span className="muted">Hidden (another user or a service)</span>}</dd>
        <dt>Parent</dt><dd>{info.parent && onPick && info.parent_pid
          ? <button type="button" className="linkbtn" onClick={() => onPick(info.parent_pid!)}>{info.parent}</button> : info.parent || "—"}</dd>
        <dt>Started</dt><dd>{info.started ? new Date(info.started * 1000).toLocaleString() : "—"}</dd>
        <dt>Memory</dt><dd>{info.memory_mb} MB{info.threads ? ` · ${info.threads} threads` : ""}</dd>
        {info.connections !== null && <><dt>Sockets</dt><dd>{info.connections}</dd></>}
        {info.children.length > 0 && <><dt>Children</dt><dd>{onPick
          ? info.children.map((c, i) => <span key={c.pid}>{i > 0 && ", "}<button type="button" className="linkbtn" onClick={() => onPick(c.pid)}>{c.name} ({c.pid})</button></span>)
          : info.children.map((c) => `${c.name} (${c.pid})`).join(", ")}</dd></>}
        {info.services.length > 0 && <><dt>Services</dt><dd>{info.services.map((s) => `${s.display_name} (${s.name})`).join(", ")}</dd></>}
        {info.cmdline_text && <><dt>Command</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{info.cmdline_text}</dd></>}
      </dl>
      <div className="row wrap" style={{ gap: 8 }}>
        <Btn sm kind="ghost" icon="refresh" onClick={reload}>Refresh</Btn>
      </div>
    </div>
  );
}

/** Confirmation that shows exactly what will happen, then runs the action and reports the result. */
export function ProcessActionDialog({ pid, action, onClose, onDone }: { pid: number; action: ProcAction; onClose: () => void; onDone?: (r: ProcResult) => void }) {
  const { toast } = useApp();
  const { info, err } = useProcess(pid);
  const [tree, setTree] = useState(false);
  const [busy, setBusy] = useState(false);
  const dialogRef = useDialog(onClose, !busy);
  const [result, setResult] = useState<ProcResult | null>(null);
  const [startedAgain, setStartedAgain] = useState<ProcResult | null>(null);

  const verb = action === "restart" ? "Restart" : info?.is_service ? "Stop service" : "End process";
  const steps = info ? (action === "restart" ? info.plans.restart : info.plans.terminate).map((s) =>
    tree && s.startsWith("taskkill") ? s.replace(/ \/F/, " /F /T") : s) : [];
  const blocked = info && (action === "restart" ? !info.can_restart : !info.can_act);

  const go = async () => {
    if (!info) return;
    setBusy(true);
    try {
      const r = await post(`/api/processes/${pid}/${action}`, { tree, started: info.started });
      const res: ProcResult = { ok: true, message: r.message, commands: r.commands, new_pid: r.new_pid, ended_id: r.ended_id };
      setResult(res);
      toast(`${info.name}: ${r.message}`);
      onDone?.(res);
    } catch (e: any) {
      setResult({ ok: false, message: e.message });
    } finally { setBusy(false); }
  };

  // After an End, the same command can be started again from here (or later, from Processes > Recently ended).
  const startAgain = async () => {
    if (!result?.ended_id || !info) return;
    setBusy(true);
    try {
      const r = await post(`/api/processes/ended/${result.ended_id}/start`, {});
      const res: ProcResult = { ok: true, message: r.message, commands: r.commands, new_pid: r.new_pid };
      setStartedAgain(res);
      toast(`${info.name}: ${r.message}`);
      onDone?.(res);
    } catch (e: any) {
      setStartedAgain({ ok: false, message: e.message });
    } finally { setBusy(false); }
  };

  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="pa-title" ref={dialogRef} tabIndex={-1}>
        <div className="row" style={{ gap: 12 }}>
          <span className={`tile ${action === "restart" ? "warn" : "bad"}`} style={{ width: 40, height: 40, borderRadius: 12 }}>
            <Icon name={action === "restart" ? "refresh" : "stop"} size={20} /></span>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 id="pa-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>{verb}{info ? `: ${info.name}` : ""}</h2>
            <div className="muted">PID {pid}{info?.user ? ` · ${info.user}` : ""}</div>
          </div>
          <button className="iconbtn" aria-label="Close" onClick={onClose} disabled={busy}><Icon name="x" size={16} /></button>
        </div>

        {err && <div className="banner bad">{err}</div>}
        {!info && !err && <div className="muted">Reading process…</div>}
        {info && !result && (
          <>
            <dl className="kv">
              <dt>Program</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{info.exe || "Unknown (Windows did not say)"}</dd>
              <dt>Service</dt><dd>{info.is_service ? info.services.map((s) => `${s.display_name} (${s.name})`).join(", ") : "No, a normal program"}</dd>
              <dt>Admin</dt><dd>{info.needs_admin ? <Chip tone="warn" icon="lock">Required, and NetworkTools is not running as admin</Chip>
                : info.admin ? "NetworkTools is running as admin" : "Not required"}</dd>
            </dl>
            <div>
              <div className="label">What will happen</div>
              <ol className="steps mono">{steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
            </div>
            {info.warnings.length > 0 && (
              <div className="banner warn" style={{ flexDirection: "column", alignItems: "flex-start", gap: 8 }}>
                {info.warnings.map((w, i) => <div key={i} className="row" style={{ gap: 8, alignItems: "flex-start" }}><Icon name="alert" size={16} />{w}</div>)}
              </div>
            )}
            {!info.is_service && info.children.length > 0 && (
              <label className="check"><input type="checkbox" checked={tree} onChange={(e) => setTree(e.target.checked)} />
                <span>End child processes too ({info.children.length})</span></label>
            )}
            <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Unsaved work in this program will be lost. This cannot be undone.</div>
            <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
              <Btn onClick={onClose} disabled={busy}>Cancel</Btn>
              <Btn kind={action === "restart" ? "primary" : "dangerfill"} icon={action === "restart" ? "refresh" : "stop"} disabled={busy || !!blocked} onClick={go}>
                {busy ? "Working…" : verb}</Btn>
            </div>
          </>
        )}
        {result && (
          <>
            <div className={`banner ${result.ok ? "accent" : "bad"}`}><span className="grow">{result.message}</span></div>
            {startedAgain && <div className={`banner ${startedAgain.ok ? "accent" : "bad"}`}><span className="grow">{startedAgain.message}</span></div>}
            {(() => {
              const cmds = [...(result.commands || []), ...(startedAgain?.commands || [])];
              return cmds.length > 0 && <div><div className="label">Commands run</div><pre className="console mono">{cmds.join("\n")}</pre></div>;
            })()}
            <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
              {!result.ok && <Btn onClick={() => setResult(null)}>Back</Btn>}
              {result.ok && result.ended_id && !startedAgain?.ok && (
                <Btn icon="play" onClick={startAgain} disabled={busy} title="Start it again with the same command line">{busy ? "Starting…" : "Start again"}</Btn>
              )}
              <Btn kind="primary" onClick={onClose} disabled={busy}>Close</Btn>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

/** Processes this app ended in this session, newest first (kept by the engine until it restarts). */
export function useEnded() {
  const [items, setItems] = useState<Ended[]>([]);
  const [n, setN] = useState(0);
  useEffect(() => {
    let alive = true;
    api<Ended[]>("/api/processes/ended").then((d) => alive && setItems(d)).catch(() => {});
    return () => { alive = false; };
  }, [n]);
  return { items, reload: () => setN((x) => x + 1) };
}

/** Confirmation for Start again: what will run, as whom, and the result. */
export function StartAgainDialog({ item, onClose, onDone }: { item: Ended; onClose: () => void; onDone?: (r: ProcResult) => void }) {
  const { toast } = useApp();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ProcResult | null>(null);
  const dialogRef = useDialog(onClose, !busy);
  const go = async () => {
    setBusy(true);
    try {
      const r = await post(`/api/processes/ended/${item.id}/start`, {});
      const res: ProcResult = { ok: true, message: r.message, commands: r.commands, new_pid: r.new_pid };
      setResult(res);
      toast(r.message);
      onDone?.(res);
    } catch (e: any) {
      setResult({ ok: false, message: e.message });
    } finally { setBusy(false); }
  };
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="sa-title" ref={dialogRef} tabIndex={-1}>
        <div className="row" style={{ gap: 12 }}>
          <span className="tile accent" style={{ width: 40, height: 40, borderRadius: 12 }}><Icon name="play" size={20} /></span>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 id="sa-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>Start again: {item.name}</h2>
            <div className="muted">Was PID {item.pid} · ended {new Date(item.ended * 1000).toLocaleTimeString()}</div>
          </div>
          <button className="iconbtn" aria-label="Close" onClick={onClose} disabled={busy}><Icon name="x" size={16} /></button>
        </div>
        {!result && (
          <>
            <div>
              <div className="label">What will happen</div>
              <ol className="steps mono">{item.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
            </div>
            {!item.services.length && item.cwd && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Starts in <span className="mono">{item.cwd}</span>, as it did before.</div>}
            {item.services.length > 0 && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Starting a service needs administrator rights.</div>}
            {item.note && <div className="banner warn"><Icon name="alert" size={16} /><span className="grow">{item.note}</span></div>}
            <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
              <Btn onClick={onClose} disabled={busy}>Cancel</Btn>
              <Btn kind="primary" icon="play" disabled={busy} onClick={go}>{busy ? "Starting…" : item.services.length ? "Start service" : "Start"}</Btn>
            </div>
          </>
        )}
        {result && (
          <>
            <div className={`banner ${result.ok ? "accent" : "bad"}`}><span className="grow">{result.message}</span></div>
            {result.commands && result.commands.length > 0 && (
              <div><div className="label">Commands run</div><pre className="console mono">{result.commands.join("\n")}</pre></div>
            )}
            <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
              {!result.ok && <Btn onClick={() => setResult(null)}>Back</Btn>}
              <Btn kind="primary" onClick={onClose}>Close</Btn>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
