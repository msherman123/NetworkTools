import { ReactNode, useEffect, useState } from "react";
import { api, del, post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { Btn, Chip, useDialog } from "./ui";

// Clean-up and control actions for Windows items (Persistence check, Windows artifacts). The engine decides what
// is allowed; this file shows it, asks for confirmation with the exact steps, runs it and offers the undo.

export interface ManageAction { id: string; label: string; danger: boolean; blocked: string | null }
export interface Manage { item: any | null; actions: ManageAction[]; admin?: boolean; note?: string }
interface Plan {
  item: any; action: string; label: string; noun: string; steps: string[]; backup: string; undo: string; warnings: string[];
  needs_admin: boolean; admin: boolean; blocked: string | null; destructive: boolean;
}
interface Result { ok: boolean; message: string; commands?: string[]; backup?: string | null }

const ICON: Record<string, string> = { start: "play", run: "play", stop: "stop", end: "stop", restart: "refresh", enable: "check",
  disable: "eyeoff", delete: "trash", uninstall: "trash", remove_entry: "trash" };
/** The action that "cleans up" an item of each kind (used by Clean up broken). */
export const REMOVE: Record<string, string> = { run_value: "delete", startup_file: "delete", service: "delete", task: "delete",
  ifeo: "delete", silent_exit: "delete", software: "remove_entry" };

export const itemKey = (it: any) => it ? `${it.kind}|${it.key || it.folder || ""}|${it.name}` : "";
const itemLabel = (it: any) => it.display || it.name;

/** Results of actions taken from this page, so rows can show what happened without a re-scan. */
export function useDone() {
  const [done, setDone] = useState<Record<string, string>>({});
  return { done, mark: (it: any, msg: string) => setDone((d) => ({ ...d, [itemKey(it)]: msg })) };
}

/** Buttons for every action an item allows. Refused ones show why on hover, or are left out when `hideBlocked`. */
export function ManageButtons({ m, done, onDone, hideBlocked }: { m?: Manage; done?: string; onDone: (it: any, msg: string) => void; hideBlocked?: boolean }) {
  const [act, setAct] = useState<string | null>(null);
  if (!m) return null;
  if (m.note) return <div className="muted" style={{ fontSize: "var(--fs-caption)" }}><Icon name="lock" size={13} /> {m.note}</div>;
  if (!m.item) return null;
  if (done) return <Chip sm tone="ok" icon="check">{done}</Chip>;
  const shown = m.actions.filter((a) => !hideBlocked || !a.blocked);
  return (
    <>
      <span className="row wrap" style={{ gap: 8 }}>
        {shown.map((a) => (
          <Btn key={a.id} sm kind={a.danger && !a.blocked ? "danger" : "secondary"} icon={ICON[a.id]} disabled={!!a.blocked}
            title={a.blocked || undefined} onClick={() => setAct(a.id)}>{a.label}</Btn>))}
        {m.admin && <span title="Windows only allows this for administrators"><Chip sm icon="lock">Admin</Chip></span>}
      </span>
      {act && <ManageDialog entries={[{ item: m.item, action: act }]} onClose={() => setAct(null)}
        onDone={(it, r) => r.ok && onDone(it, r.message)} />}
    </>
  );
}

/** Confirmation for one or many items: what will happen, what is backed up, what needs admin. Then runs them in turn. */
export function ManageDialog({ entries, onClose, onDone, title }: {
  entries: { item: any; action: string }[]; onClose: () => void; onDone?: (it: any, r: Result) => void; title?: string;
}) {
  const { toast } = useApp();
  const [plans, setPlans] = useState<(Plan | { error: string; item: any; action: string })[] | null>(null);
  const [pick, setPick] = useState<Record<number, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<Record<number, Result>>({});
  const ran = Object.keys(results).length > 0;
  const ref = useDialog(onClose, !busy);
  const many = entries.length > 1;

  useEffect(() => {
    let alive = true;
    Promise.all(entries.map((e) => post<Plan>("/api/manage/plan", e).catch((err) => ({ error: err.message, ...e }))))
      .then((ps) => {
        if (!alive) return;
        setPlans(ps);
        setPick(Object.fromEntries(ps.map((p, i) => [i, !("error" in p) && !p.blocked])));
      });
    return () => { alive = false; };
  }, []);

  const go = async () => {
    if (!plans) return;
    setBusy(true);
    let ok = 0;
    for (let i = 0; i < plans.length; i++) {
      const p = plans[i];
      if (!pick[i] || "error" in p) continue;
      let r: Result;
      try { r = await post<Result>("/api/manage/run", { item: p.item, action: p.action }); ok++; }
      catch (e: any) { r = { ok: false, message: e.message }; }
      setResults((x) => ({ ...x, [i]: r }));
      onDone?.(p.item, r);
    }
    setBusy(false);
    if (ok) toast(many ? `${ok} done` : "Done");
  };

  const first = plans?.[0];
  const one = !many && first && !("error" in first) ? first : null;
  const chosen = plans ? plans.filter((p, i) => pick[i] && !("error" in p)) as Plan[] : [];
  const anyAdmin = chosen.some((p) => p.needs_admin && !p.admin);
  const destructive = chosen.some((p) => p.destructive);
  const verb = one ? `${one.label} ${one.noun}` : title || "Clean up";
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="md-title" ref={ref} tabIndex={-1} style={{ width: "min(720px, 100%)" }}>
        <div className="row" style={{ gap: 12 }}>
          <span className={`tile ${destructive ? "bad" : "warn"}`} style={{ width: 40, height: 40, borderRadius: 12 }}>
            <Icon name={one ? ICON[one.action] : "trash"} size={20} /></span>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 id="md-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>{verb}</h2>
            <div className="muted" style={{ overflowWrap: "anywhere" }}>{one ? itemLabel(one.item) : `${entries.length} items`}</div>
          </div>
          <button className="iconbtn" aria-label="Close" onClick={onClose} disabled={busy}><Icon name="x" size={16} /></button>
        </div>
        {!plans && <div className="muted">Working out what will happen…</div>}
        {plans && !many && first && "error" in first && <div className="banner bad">{first.error}</div>}
        {one && (
          <>
            {one.blocked && <div className="banner bad"><span className="grow">{one.blocked}</span></div>}
            <div><div className="label">What will happen</div><ol className="steps mono">{one.steps.map((s, i) => <li key={i}>{s}</li>)}</ol></div>
            <dl className="kv">
              <dt>Backup</dt><dd>{one.backup ? `${one.backup}, saved before anything changes` : one.destructive ? "None (can't be undone here)" : "Not needed"}</dd>
              <dt>Undo</dt><dd>{one.undo || (one.destructive ? "No" : "Run the opposite action")}</dd>
              <dt>Admin</dt><dd>{one.needs_admin ? (one.admin ? "Required; NetworkTools is running as admin" : <Chip tone="warn" icon="lock">Required, and NetworkTools is not running as admin</Chip>) : "Not required"}</dd>
            </dl>
          </>)}
        {plans && many && (
          <div className="mlist">
            {plans.map((p, i) => {
              const err = "error" in p ? p.error : (p as Plan).blocked;
              const r = results[i];
              return (
                <label key={i} className={`mrow ${err ? "off" : ""}`}>
                  <input type="checkbox" checked={!!pick[i]} disabled={!!err || busy || ran} onChange={(e) => setPick({ ...pick, [i]: e.target.checked })} />
                  <span className="grow" style={{ minWidth: 0 }}>
                    <b>{itemLabel(p.item)}</b> <span className="muted">· {"error" in p ? p.action : `${(p as Plan).label} ${(p as Plan).noun}`}</span>
                    {!("error" in p) && (p as Plan).backup && !err && <small className="muted"> · backup: {(p as Plan).backup.toLowerCase()}</small>}
                    {err && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{err}</div>}
                    {r && <div style={{ fontSize: "var(--fs-caption)", color: r.ok ? "var(--ok)" : "var(--bad)" }}>{r.message}</div>}
                  </span>
                  {!("error" in p) && (p as Plan).needs_admin && <Chip sm icon="lock">Admin</Chip>}
                </label>);
            })}
          </div>)}
        {plans && !ran && (
          <>
            {(one ? one.warnings : [...new Set(chosen.flatMap((p) => p.warnings))]).length > 0 && (
              <div className="banner warn" style={{ flexDirection: "column", alignItems: "flex-start", gap: 8 }}>
                {(one ? one.warnings : [...new Set(chosen.flatMap((p) => p.warnings))]).map((w, i) =>
                  <div key={i} className="row" style={{ gap: 8, alignItems: "flex-start" }}><Icon name="alert" size={16} />{w}</div>)}
              </div>)}
            {many && anyAdmin && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Items marked Admin will probably be refused unless NetworkTools runs as administrator.</div>}
            <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>
              {destructive ? "Removed items are backed up first and can be put back from Backups and undo (uninstalling a program can't be undone)."
                : "Nothing is removed."} Nothing happens until you confirm.</div>
            <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
              <Btn onClick={onClose} disabled={busy}>Cancel</Btn>
              <Btn kind={destructive ? "dangerfill" : "primary"} icon={one ? ICON[one.action] : "trash"} disabled={busy || !chosen.length || !!one?.blocked} onClick={go}>
                {busy ? "Working…" : one ? one.label : `${title || "Clean up"} ${chosen.length}`}</Btn>
            </div>
          </>)}
        {ran && (
          <>
            {!many && results[0] && (
              <>
                <div className={`banner ${results[0].ok ? "accent" : "bad"}`}><span className="grow">{results[0].message}</span></div>
                {results[0].commands && results[0].commands.length > 0 && (
                  <div><div className="label">What was done</div><pre className="console mono">{results[0].commands.join("\n")}</pre></div>)}
              </>)}
            {busy && many && <div className="muted">Working… {Object.keys(results).length} of {chosen.length}</div>}
            <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
              {!many && results[0] && !results[0].ok && <Btn onClick={() => setResults({})}>Back</Btn>}
              <Btn kind="primary" onClick={onClose} disabled={busy}>Close</Btn>
            </div>
          </>)}
      </div>
    </div>
  );
}

/** Every backup taken before a removal, with Restore and Delete backup. */
export function BackupsDialog({ onClose }: { onClose: () => void }) {
  const { toast } = useApp();
  const [list, setList] = useState<any[] | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");
  const [confirm, setConfirm] = useState<{ id: string; what: "restore" | "delete" } | null>(null);
  const [msg, setMsg] = useState<Record<string, { ok: boolean; text: string }>>({});
  const ref = useDialog(onClose, !busy);
  const load = () => api<any[]>("/api/manage/backups").then(setList).catch((e) => setErr(e.message));
  useEffect(() => { load(); }, []);
  const act = async (id: string, what: "restore" | "delete") => {
    setBusy(id); setConfirm(null);
    try {
      if (what === "restore") { const r = await post<Result>(`/api/manage/backups/${encodeURIComponent(id)}/restore`, {}); setMsg((m) => ({ ...m, [id]: { ok: true, text: r.message } })); toast(r.message); }
      else { await del(`/api/manage/backups/${encodeURIComponent(id)}`); toast("Backup deleted"); }
      await load();
    } catch (e: any) { setMsg((m) => ({ ...m, [id]: { ok: false, text: e.message } })); }
    finally { setBusy(""); }
  };
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="bk-title" ref={ref} tabIndex={-1} style={{ width: "min(760px, 100%)" }}>
        <div className="row" style={{ gap: 12 }}>
          <span className="tile accent" style={{ width: 40, height: 40, borderRadius: 12 }}><Icon name="history" size={20} /></span>
          <div style={{ flex: 1 }}>
            <h2 id="bk-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>Backups and undo</h2>
            <div className="muted">Everything removed from NetworkTools is saved here first. Restore puts it back.</div>
          </div>
          <button className="iconbtn" aria-label="Close" onClick={onClose} disabled={!!busy}><Icon name="x" size={16} /></button>
        </div>
        {err && <div className="banner bad">{err}</div>}
        {!list && !err && <div className="muted">Reading backups…</div>}
        {list && list.length === 0 && <div className="muted">No backups yet. They appear here when you delete or remove something.</div>}
        {list && list.length > 0 && (
          <div className="mlist">
            {list.map((b) => (
              <div key={b.id} className="mrow">
                <span className="grow" style={{ minWidth: 0 }}>
                  <b>{b.label}</b>{b.restored && <> <Chip sm tone="ok">Restored</Chip></>}
                  <div className="muted" style={{ fontSize: "var(--fs-caption)", overflowWrap: "anywhere" }}>
                    {new Date(b.created).toLocaleString()} · {b.item.key || b.item.folder || ""}</div>
                  {msg[b.id] && <div style={{ fontSize: "var(--fs-caption)", color: msg[b.id].ok ? "var(--ok)" : "var(--bad)" }}>{msg[b.id].text}</div>}
                  {confirm && confirm.id === b.id && (
                    <div className="row wrap" style={{ gap: 8, marginTop: 8 }}>
                      <span style={{ fontSize: "var(--fs-caption)" }}>{confirm.what === "restore" ? "Put this back now?" : "Delete this backup? You won't be able to restore it."}</span>
                      <Btn sm kind={confirm.what === "delete" ? "dangerfill" : "primary"} onClick={() => act(b.id, confirm.what)}>{confirm.what === "restore" ? "Restore" : "Delete backup"}</Btn>
                      <Btn sm onClick={() => setConfirm(null)}>Cancel</Btn>
                    </div>)}
                </span>
                {confirm?.id !== b.id && (
                  <span className="row" style={{ gap: 8 }}>
                    <Btn sm icon="refresh" disabled={!!busy || b.restored} onClick={() => setConfirm({ id: b.id, what: "restore" })}>{busy === b.id ? "Working…" : "Restore"}</Btn>
                    <Btn sm kind="ghost" icon="trash" disabled={!!busy} title="Delete this backup" onClick={() => setConfirm({ id: b.id, what: "delete" })} />
                  </span>)}
              </div>))}
          </div>)}
        <div className="row" style={{ justifyContent: "flex-end" }}><Btn kind="primary" onClick={onClose} disabled={!!busy}>Close</Btn></div>
      </div>
    </div>
  );
}

/** A small yes/no confirmation used by other tools (remove a monitored device, delete a capture file). */
export function ConfirmDialog({ title, children, confirm, danger = true, disabled = false, onConfirm, onClose }: {
  title: string; children?: ReactNode; confirm: string; danger?: boolean; disabled?: boolean; onConfirm: () => Promise<any> | void; onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const ref = useDialog(onClose, !busy);
  const go = async () => {
    setBusy(true); setErr("");
    try { await onConfirm(); onClose(); } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="cf-title" ref={ref} tabIndex={-1} style={{ width: "min(480px, 100%)" }}>
        <h2 id="cf-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>{title}</h2>
        {children && <div>{children}</div>}
        {err && <div className="banner bad">{err}</div>}
        <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
          <Btn onClick={onClose} disabled={busy}>Cancel</Btn>
          <Btn kind={danger ? "dangerfill" : "primary"} onClick={go} disabled={busy || disabled}>{busy ? "Working…" : confirm}</Btn>
        </div>
      </div>
    </div>
  );
}

/** Deletes saved runs (all, or one tool's) after a confirm, since it cannot be undone. */
export function ClearHistoryButton({ tool, label = "Clear", what, onDone, sm = true, iconOnly }: {
  tool?: string; label?: string; what?: string; onDone: () => void; sm?: boolean; iconOnly?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const scope = what || (tool ? "this tool's saved runs" : "every saved run");
  return (
    <>
      {iconOnly
        ? <button type="button" className="iconbtn sm" title={`Delete ${scope}`} aria-label={`Delete ${scope}`} onClick={() => setOpen(true)}><Icon name="trash" size={16} /></button>
        : <Btn sm={sm} icon="trash" onClick={() => setOpen(true)} title={`Delete ${scope}`}>{label}</Btn>}
      {open && (
        <ConfirmDialog title={`Delete ${scope}?`} confirm="Delete" onClose={() => setOpen(false)}
          onConfirm={async () => { await del(tool ? `/api/jobs?tool=${encodeURIComponent(tool)}` : "/api/jobs"); onDone(); }}>
          <span className="muted">Their results, commands and output are removed from Run history for good. Runs still in progress are kept.</span>
        </ConfirmDialog>
      )}
    </>
  );
}
