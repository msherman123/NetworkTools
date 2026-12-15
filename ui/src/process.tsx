import { useEffect, useState } from "react";
import { api, post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { Btn, Chip, useDialog } from "./ui";

export interface ProcInfo {
  pid: number; name: string; exe: string; cmdline: string[]; cmdline_text: string; cwd: string; user: string; started: number | null;
  parent: string | null; children: { pid: number; name: string }[]; status: string; memory_mb: number; threads: number | null;
  connections: number | null; services: { name: string; display_name: string; status: string; start_type: string }[];
  is_service: boolean; admin: boolean; needs_admin: boolean; critical: boolean; is_self: boolean; can_act: boolean;
  can_restart: boolean; warnings: string[]; plans: { terminate: string[]; restart: string[] };
}

export type ProcAction = "terminate" | "restart";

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
export function ProcessDetails({ pid }: { pid: number | null }) {
  const { info, err, reload } = useProcess(pid);
  if (!pid) return <div className="muted">No process is linked to this entry.</div>;
  if (err) return <div className="banner bad"><span className="grow">{err}</span><Btn sm icon="refresh" onClick={reload}>Retry</Btn></div>;
  if (!info) return <div className="muted">Reading process…</div>;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <dl className="kv">
        <dt>Path</dt><dd className="mono" style={{ fontSize: 12 }}>{info.exe || "—"}</dd>
        <dt>User</dt><dd>{info.user || <span className="muted">Hidden (another user or a service)</span>}</dd>
        <dt>Parent</dt><dd>{info.parent || "—"}</dd>
        <dt>Started</dt><dd>{info.started ? new Date(info.started * 1000).toLocaleString() : "—"}</dd>
        <dt>Memory</dt><dd>{info.memory_mb} MB{info.threads ? ` · ${info.threads} threads` : ""}</dd>
        {info.connections !== null && <><dt>Sockets</dt><dd>{info.connections}</dd></>}
        {info.children.length > 0 && <><dt>Children</dt><dd>{info.children.map((c) => `${c.name} (${c.pid})`).join(", ")}</dd></>}
        {info.services.length > 0 && <><dt>Services</dt><dd>{info.services.map((s) => `${s.display_name} (${s.name})`).join(", ")}</dd></>}
        {info.cmdline_text && <><dt>Command</dt><dd className="mono" style={{ fontSize: 12 }}>{info.cmdline_text}</dd></>}
      </dl>
      <div className="row wrap" style={{ gap: 8 }}>
        <Btn sm kind="ghost" icon="refresh" onClick={reload}>Refresh</Btn>
      </div>
    </div>
  );
}

/** Confirmation that shows exactly what will happen, then runs the action and reports the result. */
export function ProcessActionDialog({ pid, action, onClose, onDone }: { pid: number; action: ProcAction; onClose: () => void; onDone?: () => void }) {
  const { toast } = useApp();
  const { info, err } = useProcess(pid);
  const [tree, setTree] = useState(false);
  const [busy, setBusy] = useState(false);
  const dialogRef = useDialog(onClose, !busy);
  const [result, setResult] = useState<{ ok: boolean; message: string; commands?: string[] } | null>(null);

  const verb = action === "restart" ? "Restart" : info?.is_service ? "Stop service" : "End process";
  const steps = info ? (action === "restart" ? info.plans.restart : info.plans.terminate).map((s) =>
    tree && s.startsWith("taskkill") ? s.replace(/ \/F/, " /F /T") : s) : [];
  const blocked = info && (action === "restart" ? !info.can_restart : !info.can_act);

  const go = async () => {
    if (!info) return;
    setBusy(true);
    try {
      const r = await post(`/api/processes/${pid}/${action}`, { tree, started: info.started });
      setResult({ ok: true, message: r.message, commands: r.commands });
      toast(`${info.name}: ${r.message}`);
      onDone?.();
    } catch (e: any) {
      setResult({ ok: false, message: e.message });
    } finally { setBusy(false); }
  };

  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="pa-title" ref={dialogRef} tabIndex={-1}>
        <div className="row" style={{ gap: 12 }}>
          <span className={`tile ${action === "restart" ? "warn" : "bad"}`} style={{ width: 40, height: 40, borderRadius: 12 }}>
            <Icon name={action === "restart" ? "refresh" : "stop"} size={20} /></span>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 id="pa-title" style={{ margin: 0, fontSize: 18 }}>{verb}{info ? `: ${info.name}` : ""}</h2>
            <div className="muted">PID {pid}{info?.user ? ` · ${info.user}` : ""}</div>
          </div>
          <button className="iconbtn" aria-label="Close" onClick={onClose} disabled={busy}><Icon name="x" size={16} /></button>
        </div>

        {err && <div className="banner bad">{err}</div>}
        {!info && !err && <div className="muted">Reading process…</div>}
        {info && !result && (
          <>
            <dl className="kv">
              <dt>Program</dt><dd className="mono" style={{ fontSize: 12 }}>{info.exe || "Unknown (Windows did not say)"}</dd>
              <dt>Service</dt><dd>{info.is_service ? info.services.map((s) => `${s.display_name} (${s.name})`).join(", ") : "No, a normal program"}</dd>
              <dt>Admin</dt><dd>{info.needs_admin ? <Chip tone="warn" icon="lock">Required, and NetworkTools is not running as admin</Chip>
                : info.admin ? "NetworkTools is running as admin" : "Not required"}</dd>
            </dl>
            <div>
              <div className="label">What will happen</div>
              <ol className="steps mono">{steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
            </div>
            {info.warnings.length > 0 && (
              <div className="banner warn" style={{ flexDirection: "column", alignItems: "flex-start", gap: 6 }}>
                {info.warnings.map((w, i) => <div key={i} className="row" style={{ gap: 8, alignItems: "flex-start" }}><Icon name="alert" size={14} />{w}</div>)}
              </div>
            )}
            {!info.is_service && info.children.length > 0 && (
              <label className="check"><input type="checkbox" checked={tree} onChange={(e) => setTree(e.target.checked)} />
                <span>End child processes too ({info.children.length})</span></label>
            )}
            <div className="muted" style={{ fontSize: 12 }}>Unsaved work in this program will be lost. This cannot be undone.</div>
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
