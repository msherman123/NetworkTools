import { useEffect, useMemo, useState } from "react";
import { api, post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { ConfirmDialog } from "./manage";
import { RestartAdmin } from "./shell";
import { ProgramPanel } from "./programs";
import { Btn, Chip, FilterChip, Search, Tile, Tone, useDialog } from "./ui";
import { ctxMenu } from "./menu";

// Recover files: results views for Drives and cards, Recycle Bin, Previous versions, Deleted files and Lost partitions,
// plus the folder chooser that the tool settings use. Recovered files never go back to the drive being recovered.

const when = (t: number) => (t ? new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "—");

/** A folder path with a Browse button that opens Windows' folder picker on this PC. */
export function FolderInput({ value, set, title, placeholder, required }: { value: string; set: (v: string) => void; title?: string; placeholder?: string; required?: boolean }) {
  const { toast } = useApp();
  const [busy, setBusy] = useState(false);
  const browse = async () => {
    setBusy(true);
    try {
      const r = await post<{ path: string }>("/api/pick-folder", { title: title || "Choose a folder", initial: value });
      if (r.path) set(r.path);
    } catch (e: any) { toast(e.message, "bad"); } finally { setBusy(false); }
  };
  return (
    <span className="row" style={{ gap: 8 }}>
      <input className="input" style={{ flex: 1, minWidth: 0 }} value={value} required={required} placeholder={placeholder}
        spellCheck={false} onChange={(e) => set(e.target.value)} />
      <Btn icon="folder" onClick={browse} disabled={busy} title="Choose a folder with Windows' folder picker (it may open behind this window)">
        {busy ? "Choosing…" : "Browse…"}</Btn>
    </span>
  );
}

/** A select whose choices come from the engine (for example the drives plugged in right now), with a refresh button. */
export function LiveSelect({ from, value, set }: { from: string; value: string; set: (v: string) => void }) {
  const [opts, setOpts] = useState<{ value: string; label: string }[] | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const load = (fresh = false) => {
    setBusy(true); setErr("");
    api<{ value: string; label: string }[]>(from + (fresh ? "?fresh=true" : "")).then(setOpts).catch((e) => setErr(e.message)).finally(() => setBusy(false));
  };
  useEffect(() => { load(); }, [from]); // eslint-disable-line react-hooks/exhaustive-deps
  const known = !value || (opts || []).some((o) => o.value === value);
  return (
    <span style={{ display: "flex", flexDirection: "column", gap: 4 }}>
      <span className="row" style={{ gap: 8 }}>
        <select className="input" style={{ flex: 1, minWidth: 0 }} value={value} onChange={(e) => set(e.target.value)}>
          <option value="" disabled>{opts === null ? "Loading…" : opts.length ? "Choose…" : "Nothing found"}</option>
          {!known && <option value={value}>{value} (not connected now)</option>}
          {(opts || []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <button type="button" className="iconbtn" title="Look again (after plugging in a card or drive)" aria-label="Refresh the list" disabled={busy} onClick={() => load(true)}>
          <Icon name="refresh" size={16} /></button>
      </span>
      {err && <small style={{ color: "var(--bad-text)" }}>{err}</small>}
    </span>
  );
}

const CHANCE: Record<string, [Tone, string]> = { good: ["ok", "Good chance"], fair: ["warn", "Some chance"], low: ["bad", "Low chance"] };

function driveIcon(kind: string) {
  if (kind.startsWith("Memory card") || kind.startsWith("USB")) return "chip";
  return "monitor";
}

function MissingPrograms({ programs }: { programs: Record<string, boolean> }) {
  if (programs.photorec && programs.winfr) return null;
  const none = !programs.photorec && !programs.winfr;
  return <ProgramPanel ids={["testdisk", "winfr"]} required={none} anyOf compact
    title={none ? "Install a recovery program to get deleted files back" : undefined} />;
}

function AdminNote({ admin, what = "Recovering deleted files and finding partitions read the drive directly, which needs administrator rights." }: { admin: boolean; what?: string }) {
  if (admin) return null;
  return <div className="banner warn"><span className="grow"><Icon name="lock" size={13} /> {what}</span><RestartAdmin /></div>;
}

export function DrivesView({ d }: { d: any }) {
  const { runTool } = useApp();
  const vols: any[] = d.volumes || [];
  const bare: any[] = (d.disks || []).filter((x: any) => !x.letters.length && !x.system);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <AdminNote admin={d.admin} />
      <MissingPrograms programs={d.programs || {}} />
      <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>
        Stop using a drive or card as soon as you notice files are missing: anything saved to it can overwrite them.
        Recovered files always go to a different drive.
      </div>
      <div className="cards">
        {vols.map((v) => {
          const [tone, word] = CHANCE[v.chance] || ["neutral", v.chance];
          const used = v.size ? Math.round((v.used / v.size) * 100) : 0;
          return (
            <section key={v.letter} className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }} {...ctxMenu(() => ({ label: `${v.letter} options`, head: `${v.letter} ${v.label || v.disk_name || v.kind}`, width: 240, items: [
              { icon: "download", label: "Recover deleted files", onClick: () => runTool("recover_deleted", { source: v.letter, method: v.method === "photorec" ? "photorec" : "auto" }, false) },
              v.fs === "NTFS" && { icon: "history", label: "Previous versions", onClick: () => runTool("previous_versions", { path: v.letter + "\\" }, false) },
              v.disk !== null && { icon: "subnet", label: "Find lost partitions", onClick: () => runTool("lost_partitions", { disk: `disk:${v.disk}` }, false) },
              "-",
              { icon: "folder", label: "Show in File Explorer", onClick: () => { post("/api/reveal", { path: v.letter + "\\" }).catch(() => {}); } },
              { icon: "copy", label: "Copy drive letter", onClick: () => navigator.clipboard.writeText(v.letter) },
            ] }))}>
              <div className="row" style={{ gap: 12, alignItems: "flex-start" }}>
                <Tile icon={driveIcon(v.kind)} size={36} tone={v.removable ? "accent" : "neutral"} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <b>{v.letter} {v.label || v.disk_name || v.kind}</b>
                  <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{v.kind} · {v.fs} · {v.size_text} ({v.free_text} free){v.system ? " · Windows" : ""}</div>
                </div>
                <Chip sm tone={tone}>{word}</Chip>
              </div>
              <div className="meter" aria-label={`${used}% used`} style={{ height: 6, borderRadius: 4, background: "var(--surface2)", overflow: "hidden" }}>
                <span style={{ display: "block", height: "100%", width: `${used}%`, background: "var(--accent)" }} /></div>
              <div className="dim" style={{ fontSize: "var(--fs-caption)" }}>{v.note}</div>
              <div className="row wrap" style={{ gap: 8, marginTop: "auto" }}>
                <Btn sm kind="primary" icon="download" onClick={() => runTool("recover_deleted", { source: v.letter, method: v.method === "photorec" ? "photorec" : "auto" }, false)}>Recover deleted files</Btn>
                {v.fs === "NTFS" && <Btn sm icon="history" onClick={() => runTool("previous_versions", { path: v.letter + "\\" }, false)}>Previous versions</Btn>}
                {v.fs === "RAW" && v.disk !== null && <Btn sm icon="subnet" onClick={() => runTool("lost_partitions", { disk: `disk:${v.disk}` }, false)}>Find lost partitions</Btn>}
              </div>
            </section>
          );
        })}
      </div>
      {bare.length > 0 && (
        <>
          <h3 style={{ margin: "8px 0 0", fontSize: "var(--fs-body)" }}>Disks and cards with no drive letter</h3>
          <div className="cards">
            {bare.map((x) => (
              <section key={x.number} className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }} {...ctxMenu(() => ({ label: `Disk ${x.number} options`, head: `Disk ${x.number}: ${x.name || x.kind}`, width: 260, items: [
                { icon: "download", label: "Scan whole disk with PhotoRec", onClick: () => runTool("recover_deleted", { source: `disk:${x.number}`, method: "photorec" }, false) },
                { icon: "subnet", label: "Find lost partitions", onClick: () => runTool("lost_partitions", { disk: `disk:${x.number}` }, false) },
              ] }))}>
                <div className="row" style={{ gap: 12 }}>
                  <Tile icon={driveIcon(x.kind)} size={36} tone="warn" />
                  <div style={{ flex: 1, minWidth: 0 }}><b>Disk {x.number}: {x.name || x.kind}</b>
                    <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{x.kind} · {x.size_text}{x.style ? ` · ${x.style}` : ""}</div></div>
                </div>
                <div className="dim" style={{ fontSize: "var(--fs-caption)" }}>{x.note}</div>
                <div className="row wrap" style={{ gap: 8 }}>
                  <Btn sm kind="primary" icon="download" onClick={() => runTool("recover_deleted", { source: `disk:${x.number}`, method: "photorec" }, false)}>Scan whole disk with PhotoRec</Btn>
                  <Btn sm icon="subnet" onClick={() => runTool("lost_partitions", { disk: `disk:${x.number}` }, false)}>Find lost partitions</Btn>
                </div>
              </section>))}
          </div>
        </>
      )}
      {d.trim && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>TRIM is on for this PC's SSDs, so files deleted from an internal SSD are usually gone within minutes. Memory cards, USB sticks and hard disks aren't affected.</div>}
    </div>
  );
}

/** Choose "put back" or "copy to a folder" for the selected items, then call the engine. */
function RestoreDialog({ count, canPutBack, putBackNote, onClose, onRun }: {
  count: number; canPutBack: number; putBackNote: string; onClose: () => void; onRun: (to: string, folder: string) => Promise<any>;
}) {
  const [to, setTo] = useState(canPutBack ? "original" : "folder");
  const [folder, setFolder] = useState(localStorage.getItem("nt-restore-folder") || "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const ref = useDialog(onClose, !busy);
  const go = async () => {
    setBusy(true); setErr("");
    try { if (to === "folder") localStorage.setItem("nt-restore-folder", folder); await onRun(to, folder); onClose(); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="rs-title" ref={ref} tabIndex={-1} style={{ width: "min(520px, 100%)" }}>
        <h2 id="rs-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>Restore {count} item{count === 1 ? "" : "s"}</h2>
        <label className="check"><input type="radio" name="rs-to" checked={to === "original"} disabled={!canPutBack} onChange={() => setTo("original")} />
          <span>Put back where it was{canPutBack < count && canPutBack > 0 ? ` (${canPutBack} of ${count})` : ""}<br /><small className="muted">{putBackNote}</small></span></label>
        <label className="check"><input type="radio" name="rs-to" checked={to === "folder"} onChange={() => setTo("folder")} />
          <span>Copy to a folder<br /><small className="muted">Leaves the originals untouched. Best when you're not sure which copy you want.</small></span></label>
        {to === "folder" && <FolderInput value={folder} set={setFolder} title="Choose where to copy the items" placeholder="D:\Restored" />}
        {err && <div className="banner bad">{err}</div>}
        <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
          <Btn onClick={onClose} disabled={busy}>Cancel</Btn>
          <Btn kind="primary" icon="download" onClick={go} disabled={busy || (to === "folder" && !folder.trim())}>{busy ? "Working…" : to === "original" ? "Put back" : "Copy"}</Btn>
        </div>
      </div>
    </div>
  );
}

function Outcome({ r, onClose }: { r: any; onClose: () => void }) {
  if (!r) return null;
  return (
    <div className={`banner ${r.skipped?.length ? "warn" : "accent"}`}>
      <span className="grow"><b>{r.message}.</b>
        {r.skipped?.length > 0 && <ul style={{ margin: "8px 0 0", paddingLeft: 20 }}>{r.skipped.slice(0, 8).map((s: any, i: number) => <li key={i}>{s.item}: {s.why}</li>)}</ul>}
      </span>
      {r.done?.[0]?.to && <Btn sm icon="folder" onClick={() => post("/api/reveal", { path: r.done[0].to }).catch(() => {})}>Show</Btn>}
      <button type="button" className="iconbtn sm" aria-label="Dismiss" onClick={onClose}><Icon name="x" size={16} /></button>
    </div>
  );
}

function useSelection<T extends { id: string }>(rows: T[]) {
  const [sel, setSel] = useState<Set<string>>(new Set());
  const toggle = (id: string) => setSel((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const all = (ids: string[]) => setSel((s) => (ids.every((i) => s.has(i)) ? new Set() : new Set(ids)));
  const chosen = rows.filter((r) => sel.has(r.id));
  return { sel, toggle, all, chosen, clear: () => setSel(new Set()), only: (id: string) => setSel(new Set([id])) };
}

export function RecycleBinView({ d }: { d: any }) {
  const [items, setItems] = useState<any[]>(d.items || []);
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [open, setOpen] = useState(false);
  const [result, setResult] = useState<any>(null);
  const shown = useMemo(() => items.filter((i) => (!type || i.type === type) && (!q || `${i.name} ${i.original}`.toLowerCase().includes(q.toLowerCase()))), [items, q, type]);
  const s = useSelection(items);
  const types = [...new Set(items.map((i) => i.type))].sort();
  if (!items.length) return <div className="muted">The Recycle Bin is empty{d.everyone ? " for every user" : ""}. Files deleted with Shift+Delete, from a memory card or USB stick, or from a network share skip the Recycle Bin; try Deleted files or Previous versions.</div>;
  const canPutBack = s.chosen.filter((i) => !i.exists_now).length;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <Outcome r={result} onClose={() => setResult(null)} />
      <div className="row wrap" style={{ gap: 8 }}>
        <Search value={q} onChange={setQ} placeholder="Find by name or folder" />
        {types.map((t) => <FilterChip key={t} label={t} on={type === t} onClick={() => setType(type === t ? "" : t)} count={items.filter((i) => i.type === t).length} />)}
        <span style={{ marginLeft: "auto" }} className="row">
          <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{s.chosen.length ? `${s.chosen.length} selected` : `${items.length} items`}</span>
          <Btn sm kind="primary" icon="download" disabled={!s.chosen.length} onClick={() => setOpen(true)}>Restore…</Btn>
        </span>
      </div>
      <div className="tablebox"><div className="scroll">
        <table className="t">
          <thead><tr>
            <th style={{ width: 1 }}><input type="checkbox" aria-label="Select all shown" checked={shown.length > 0 && shown.every((i) => s.sel.has(i.id))} onChange={() => s.all(shown.map((i) => i.id))} /></th>
            <th>Name</th><th>Was in</th><th>Deleted</th><th>Size</th>{d.everyone && <th>User</th>}</tr></thead>
          <tbody>
            {shown.map((i) => (
              <tr key={i.id} onClick={() => s.toggle(i.id)} style={{ cursor: "pointer" }} {...ctxMenu(() => ({ label: `${i.name} options`, head: i.name, width: 250, items: [
                { icon: "download", label: s.sel.has(i.id) && s.chosen.length > 1 ? `Restore ${s.chosen.length} selected…` : "Restore…", onClick: () => { if (!s.sel.has(i.id)) s.only(i.id); setOpen(true); } },
                { icon: "check", label: s.sel.has(i.id) ? "Unselect" : "Select", onClick: () => s.toggle(i.id) },
                "-",
                { icon: "folder", label: "Show original folder", title: i.folder, onClick: () => { post("/api/reveal", { path: i.folder }).catch(() => {}); } },
                { icon: "copy", label: "Copy original path", onClick: () => navigator.clipboard.writeText(i.original || i.folder) },
              ] }))}>
                <td><input type="checkbox" aria-label={`Select ${i.name}`} checked={s.sel.has(i.id)} onChange={() => s.toggle(i.id)} onClick={(e) => e.stopPropagation()} /></td>
                <td><span className="row" style={{ gap: 8 }}><Icon name={i.is_dir ? "folder" : "file"} size={16} /><b>{i.name}</b>
                  {i.exists_now && <span title="A file with this name is in that folder now"><Chip sm tone="warn">Exists now</Chip></span>}</span></td>
                <td className="dim ellipsis" style={{ maxWidth: 360 }} title={i.folder}>{i.folder}</td>
                <td className="dim" style={{ whiteSpace: "nowrap" }}>{when(i.deleted)}</td>
                <td className="dim" style={{ whiteSpace: "nowrap" }}>{i.is_dir ? "" : i.size_text}</td>
                {d.everyone && <td className="dim mono" style={{ fontSize: "var(--fs-caption)" }}>{i.user}</td>}
              </tr>))}
          </tbody>
        </table>
      </div></div>
      {open && <RestoreDialog count={s.chosen.length} canPutBack={canPutBack}
        putBackNote="Moves it out of the Recycle Bin into its original folder. Items whose name is already taken there are left alone."
        onClose={() => setOpen(false)}
        onRun={async (to, folder) => {
          const r = await post<any>("/api/recover/recycle", { ids: s.chosen.map((i) => i.id), to, folder });
          setResult(r);
          if (to === "original") { const back = new Set(r.done.map((x: any) => x.to)); setItems((xs) => xs.filter((x) => !back.has(x.original))); }
          s.clear();
        }} />}
    </div>
  );
}

const VSTATUS: Record<string, Tone> = { "Deleted now": "bad", Changed: "warn", Same: "neutral", Folder: "neutral" };

export function VersionsView({ d }: { d: any }) {
  const [open, setOpen] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [q, setQ] = useState("");
  const rows: any[] = d.rows || [];
  const shown = rows.filter((r) => !q || r.path.toLowerCase().includes(q.toLowerCase()));
  const s = useSelection(rows);
  if (!d.copies?.length) return (
    <div className="banner warn"><span className="grow">There are no shadow copies of {d.target?.slice(0, 2)}, so Windows has no previous versions to offer.
      Turn on System Protection for the drive (System Properties &gt; System Protection) so it keeps them from now on, or try Deleted files.</span></div>);
  const canPutBack = s.chosen.filter((r) => r.status === "Deleted now").length;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <Outcome r={result} onClose={() => setResult(null)} />
      <div className="statrow">
        <div><b>{d.copies.length}</b><small>shadow copies</small></div>
        <div><b>{when(d.copies[d.copies.length - 1].created).split(",")[0]}</b><small>oldest</small></div>
        <div><b>{when(d.copies[0].created).split(",")[0]}</b><small>newest</small></div>
        <div><b style={{ color: rows.some((r) => r.status === "Deleted now") ? "var(--bad)" : undefined }}>{rows.filter((r) => r.status === "Deleted now").length}</b><small>deleted since</small></div>
      </div>
      {!rows.length ? <div className="muted">Nothing in {d.target} differs from its previous versions{d.total ? ` (${d.total} versions checked)` : ""}. Choose Everything under Show to list them all.</div> : <>
        <div className="row wrap" style={{ gap: 8 }}>
          <Search value={q} onChange={setQ} placeholder="Find by name" />
          <span style={{ marginLeft: "auto" }} className="row">
            <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{s.chosen.length ? `${s.chosen.length} selected` : `${rows.length} versions`}</span>
            <Btn sm kind="primary" icon="download" disabled={!s.chosen.length} onClick={() => setOpen(true)}>Restore…</Btn>
          </span>
        </div>
        <div className="tablebox"><div className="scroll">
          <table className="t">
            <thead><tr>
              <th style={{ width: 1 }}><input type="checkbox" aria-label="Select all shown" checked={shown.length > 0 && shown.every((r) => s.sel.has(r.id))} onChange={() => s.all(shown.map((r) => r.id))} /></th>
              <th>Status</th><th>Name</th><th>Copy from</th><th>Modified then</th><th>Size</th></tr></thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.id} onClick={() => s.toggle(r.id)} style={{ cursor: "pointer" }} {...ctxMenu(() => ({ label: `${r.name} options`, head: r.name, width: 250, items: [
                  { icon: "download", label: s.sel.has(r.id) && s.chosen.length > 1 ? `Restore ${s.chosen.length} selected…` : "Restore…", onClick: () => { if (!s.sel.has(r.id)) s.only(r.id); setOpen(true); } },
                  { icon: "check", label: s.sel.has(r.id) ? "Unselect" : "Select", onClick: () => s.toggle(r.id) },
                  "-",
                  { icon: "copy", label: "Copy path", onClick: () => navigator.clipboard.writeText(r.path) },
                ] }))}>
                  <td><input type="checkbox" aria-label={`Select ${r.name}`} checked={s.sel.has(r.id)} onChange={() => s.toggle(r.id)} onClick={(e) => e.stopPropagation()} /></td>
                  <td><Chip sm tone={VSTATUS[r.status]}>{r.status}</Chip></td>
                  <td title={r.path}><span className="row" style={{ gap: 8 }}><Icon name={r.is_dir ? "folder" : "file"} size={16} /><b>{r.name}</b></span></td>
                  <td className="dim" style={{ whiteSpace: "nowrap" }}>{when(r.snapshot)}</td>
                  <td className="dim" style={{ whiteSpace: "nowrap" }}>{when(r.modified)}</td>
                  <td className="dim" style={{ whiteSpace: "nowrap" }}>{r.size_text}</td>
                </tr>))}
            </tbody>
          </table>
        </div></div>
      </>}
      {open && <RestoreDialog count={s.chosen.length} canPutBack={canPutBack}
        putBackNote="Only for items deleted since: copies the old version back into its folder. Files that exist now are never replaced."
        onClose={() => setOpen(false)}
        onRun={async (to, folder) => {
          const chosen = to === "original" ? s.chosen.filter((r) => r.status === "Deleted now") : s.chosen;
          const r = await post<any>("/api/recover/versions", { ids: chosen.map((x) => x.id), to, folder, originals: Object.fromEntries(chosen.map((x) => [x.id, x.path])) });
          setResult(r); s.clear();
        }} />}
    </div>
  );
}

export function RecoveredView({ d }: { d: any }) {
  const reveal = (path: string) => post("/api/reveal", { path }).catch(() => {});
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {d.stopped && <div className="banner warn"><span className="grow">Stopped before the end. Everything found until then was kept; run again to search the rest.</span></div>}
      <div className="statrow">
        <div><b>{d.files.toLocaleString()}</b><small>files recovered</small></div>
        <div><b>{d.size_text}</b><small>in total</small></div>
        <div><b>{d.source}</b><small>recovered from</small></div>
        <div><b style={{ fontSize: "var(--fs-body)" }}>{d.method}</b><small>method</small></div>
      </div>
      {d.by_type?.length > 0 && <div className="row wrap" style={{ gap: 8 }}>{d.by_type.map((t: any) => <Chip key={t.type} sm>{t.type}: {t.files.toLocaleString()}</Chip>)}</div>}
      <div className="row wrap" style={{ gap: 8 }}>
        <span className="mono dim ellipsis" style={{ fontSize: "var(--fs-caption)", flex: 1, minWidth: 0 }} title={d.folder}>{d.folder}</span>
        <Btn sm icon="folder" onClick={() => reveal(d.folder)}>Show folder</Btn>
        {d.report && <Btn sm icon="file" onClick={() => reveal(d.report)}>Show report</Btn>}
      </div>
      {!d.files && (
        <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>
          Nothing was found. {d.trim ? "This is an SSD with TRIM, which usually erases deleted files for good. " : ""}
          Try again with Windows File Recovery's Extensive mode, with PhotoRec, or with Search the whole drive (under Advanced options).
        </div>)}
      {d.files > 0 && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Check the files before deleting anything else: some may be damaged or only partly recovered, especially large videos. Recovered files often have new names; dates may be the recovery date.</div>}
    </div>
  );
}

export function PartitionsView({ d }: { d: any }) {
  const { toast, runTool } = useApp();
  const [confirm, setConfirm] = useState(false);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {d.stopped && <div className="banner warn"><span className="grow">Stopped before TestDisk finished searching.</span></div>}
      {d.found?.length ? (
        <div className="cards">
          {d.found.map((p: any, i: number) => (
            <section key={i} className="card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div className="row" style={{ gap: 8 }}><Tile icon="subnet" size={30} tone={p.status === "Deleted" ? "warn" : "accent"} />
                <b style={{ flex: 1 }}>{p.fs}{p.label ? ` · ${p.label}` : ""}</b>{p.status && <Chip sm>{p.status}</Chip>}</div>
              <div className="dim mono" style={{ fontSize: "var(--fs-caption)" }}>{p.detail}</div>
            </section>))}
        </div>
      ) : <div className="muted">TestDisk found no partitions on disk {d.disk}. PhotoRec can still find files by their contents.</div>}
      <div className="banner accent">
        <span className="grow">This search only read the disk. The safest next step is to copy the files off with PhotoRec. To write a found partition back
          (so the card works again with its files), open TestDisk, choose the partitions and use Write.</span>
        <Btn sm kind="primary" icon="download" onClick={() => runTool("recover_deleted", { source: `disk:${d.disk}`, method: "photorec" }, false)}>Recover files with PhotoRec</Btn>
        <Btn sm icon="terminal" onClick={() => setConfirm(true)}>Open TestDisk</Btn>
      </div>
      {confirm && (
        <ConfirmDialog title={`Open TestDisk on disk ${d.disk}?`} confirm="Open TestDisk" danger={false} onClose={() => setConfirm(false)}
          onConfirm={async () => { await post("/api/recover/open", { program: "testdisk", disk: d.disk }); toast("TestDisk opened in its own window"); }}>
          <p style={{ marginTop: 0 }}>TestDisk opens in a console window on disk {d.disk}. Choose Analyse, then Quick Search. Its Write step changes the
            disk's partition table and can't be undone from here, so copy important files off first.</p>
          <p className="muted" style={{ fontSize: "var(--fs-caption)", marginBottom: 0 }}>Its log is saved in NetworkTools' data folder under recovery.</p>
        </ConfirmDialog>)}
    </div>
  );
}
