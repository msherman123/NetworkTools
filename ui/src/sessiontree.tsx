import { DragEvent, KeyboardEvent, ReactNode, useMemo, useState } from "react";
import { ago, del, Device, post, put } from "./api";
import { Icon } from "./icons";
import { ctxMenu, MenuEntry, MenuSpec } from "./menu";
import { isPinned, pinHost, unpinHost, forgetHost, QuickState } from "./quick";
import { deviceIcon, deviceName, Search } from "./ui";

/** The connection types a saved session can hold (serial has its own panel and is not saved here). */
export type Proto = "ssh" | "rdp" | "web" | "smb" | "telnet" | "serial";
/** How to reach a host. Never holds a password. */
export interface Conn {
  proto: Proto; host: string; port: number; user: string; auth?: string; key_id?: string; encryption?: string;
  ciphers?: string[]; macs?: string[]; kex?: string[]; scheme?: string; window?: boolean; telnet_mode?: string; newline?: string;
  fullscreen?: boolean; admin?: boolean;
}
export interface Saved extends Conn { id: string; name: string; folder: string; created: number; last_used?: number | null; notes?: string }
export interface SavedState { sessions: Saved[]; folders: string[] }

export const PROTO_ICON: Record<string, string> = { ssh: "terminal", telnet: "terminal", serial: "terminal", rdp: "monitor", web: "globe", smb: "folder" };
export const PROTO_LABEL: Record<string, string> = { ssh: "SSH", telnet: "Telnet", serial: "Serial", rdp: "Remote Desktop", web: "Web", smb: "File shares" };
export const DEFAULT_PORT: Record<Proto, number> = { ssh: 22, rdp: 3389, web: 443, smb: 445, telnet: 23, serial: 0 };

/** user@host:port, leaving out the port when it is the usual one. */
export function addr(c: Conn) {
  const port = c.port && c.port !== DEFAULT_PORT[c.proto] && !(c.proto === "web" && c.port === 80 && c.scheme === "http") ? `:${c.port}` : "";
  return `${c.user ? c.user + "@" : ""}${c.host}${port}`;
}
/** A recent connection (what the engine records) as a Conn. */
export function fromRecent(r: { host: string; kind: string; port: number | null; user: string }): Conn {
  const proto = (["ssh", "rdp", "web", "smb", "telnet"].includes(r.kind) ? r.kind : "ssh") as Proto;
  return { proto, host: r.host, port: r.port || DEFAULT_PORT[proto], user: r.user || "", scheme: proto === "web" && r.port === 80 ? "http" : "https" };
}

export interface TreeActions {
  launch: (c: Conn, saved?: Saved) => void;   // connect now (double-click, Enter)
  load: (c: Conn, saved?: Saved) => void;     // put it in the form (single click)
  saveAs: (c: Conn) => void;                  // open the form's save box with this connection
  reload: () => void;                         // fetch saved sessions again
  act: (fn: () => Promise<any>, ok?: string) => void;
  go: (path: string) => void;
}

/** "just now", "5 min ago", "3 h ago", or the date. */
export function since(ts: number | null | undefined) {
  const a = ago(ts);
  return a === "now" ? "just now" : / (min|h)$/.test(a) ? `${a} ago` : a;
}

const foldKey = "nt-cx-fold";
function useFolds(): [Record<string, boolean>, (k: string, closed: boolean) => void] {
  const [f, setF] = useState<Record<string, boolean>>(() => { try { return JSON.parse(localStorage.getItem(foldKey) || "{}"); } catch { return {}; } });
  return [f, (k, closed) => setF((o) => { const n = { ...o, [k]: closed }; localStorage.setItem(foldKey, JSON.stringify(n)); return n; })];
}

/** The left pane of Connect: saved sessions in folders, recent connections and discovered devices. */
export function SessionTree({ saved, quick, devices, selected, liveHosts, actions }: {
  saved: SavedState; quick: QuickState; devices: Device[]; selected: string | null; liveHosts: Set<string>; actions: TreeActions;
}) {
  const [q, setQ] = useState("");
  const [folds, setFold] = useFolds();
  const [renaming, setRenaming] = useState<string | null>(null);
  const [newFolder, setNewFolder] = useState<string | null>(null);
  const [dropOn, setDropOn] = useState<string | null>(null);
  const { launch, load, saveAs, reload, act, go } = actions;
  const n = q.trim().toLowerCase();
  const hit = (...v: (string | null | undefined)[]) => !n || v.some((x) => x && x.toLowerCase().includes(n));

  const sessions = useMemo(() => saved.sessions.filter((s) => hit(s.name, s.host, s.user, s.folder, PROTO_LABEL[s.proto])), [saved, n]);
  const byFolder = useMemo(() => {
    const m = new Map<string, Saved[]>(saved.folders.map((f) => [f, []]));
    for (const s of sessions) { if (!m.has(s.folder)) m.set(s.folder, []); m.get(s.folder)!.push(s); }
    for (const l of m.values()) l.sort((a, b) => a.name.localeCompare(b.name));
    return m;
  }, [sessions, saved.folders]);
  const loose = byFolder.get("") || [];
  const folders = saved.folders.filter((f) => !n || (byFolder.get(f)?.length ?? 0) > 0 || f.toLowerCase().includes(n));
  const recent = quick.recent.filter((r) => hit(r.host, r.user, r.kind)).slice(0, n ? 30 : 8);
  const devs = devices.filter((d) => hit(d.ip, d.name, d.hostname, d.vendor)).slice(0, n ? 60 : 30);

  // ---- saved session actions ----
  const move = (s: Saved, folder: string) => act(() => put(`/api/saved-sessions/${s.id}`, { ...s, folder }).then(reload), folder ? `Moved to ${folder}` : "Moved to the top level");
  const remove = (s: Saved) => {
    if (!confirm(`Delete the saved session "${s.name}"? Saved passwords for it stay in Windows Credential Manager.`)) return;
    act(() => del(`/api/saved-sessions/${s.id}`).then(reload), "Saved session deleted");
  };
  const pinItems = (host: string): MenuEntry => isPinned(host)
    ? { icon: "pin", label: "Unpin from Quick connect", onClick: () => act(() => unpinHost(host), "Unpinned") }
    : { icon: "pin", label: "Pin to Quick connect", onClick: () => act(() => pinHost(host), "Pinned to Quick connect on the Overview") };
  const savedMenu = (s: Saved): MenuSpec => ({ label: `Actions for ${s.name}`, head: s.name, width: 250, items: [
    { icon: "connect", label: "Connect", hint: "Double-click", onClick: () => launch(s, s) },
    { icon: "edit", label: "Edit", hint: "Click", onClick: () => load(s, s) },
    { icon: "copy", label: "Duplicate", onClick: () => act(() => post("/api/saved-sessions", { ...s, id: undefined, name: `${s.name} (copy)` }).then(reload), "Duplicated") },
    "-", { heading: "Move to" },
    s.folder && { icon: "folder", label: "Top level", onClick: () => move(s, "") },
    ...saved.folders.filter((f) => f !== s.folder).map((f) => ({ icon: "folder", label: f, onClick: () => move(s, f) })),
    "-", pinItems(s.host),
    { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(s.host)}`) },
    { icon: "copy", label: "Copy address", onClick: () => navigator.clipboard?.writeText(s.host) },
    "-", { icon: "trash", label: "Delete", danger: true, onClick: () => remove(s) },
  ] });
  const folderMenu = (f: string): MenuSpec => ({ label: `Folder ${f}`, head: f, width: 240, items: [
    { icon: "edit", label: "Rename", onClick: () => setRenaming(f) },
    { icon: "plus", label: "New folder", onClick: () => setNewFolder("") },
    "-", { icon: "trash", label: "Delete folder", title: "Its sessions move to the top level", danger: true,
      onClick: () => act(() => del(`/api/session-folders?name=${encodeURIComponent(f)}`).then(reload), "Folder deleted. Its sessions moved to the top level.") },
  ] });
  const recentMenu = (r: QuickState["recent"][number]): MenuSpec => ({ label: `Actions for ${r.host}`, head: r.host, width: 250, items: [
    { icon: "connect", label: "Connect", hint: "Double-click", onClick: () => launch(fromRecent(r)) },
    { icon: "edit", label: "Open in the form", hint: "Click", onClick: () => load(fromRecent(r)) },
    { icon: "star", label: "Save as session", onClick: () => saveAs(fromRecent(r)) },
    "-", pinItems(r.host),
    { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(r.host)}`) },
    { icon: "x", label: "Remove from recent", onClick: () => act(() => forgetHost(r.host), "Removed from recent") },
  ] });
  const deviceMenu = (d: Device): MenuSpec => ({ label: `Actions for ${deviceName(d)}`, head: deviceName(d), width: 250, items: [
    { icon: "edit", label: "Use this address", hint: "Click", onClick: () => load({ proto: "ssh", host: d.ip!, port: 22, user: "" }) },
    { icon: "star", label: "Save as session", onClick: () => saveAs({ proto: "ssh", host: d.ip!, port: 22, user: "" }) },
    "-", pinItems(d.ip!),
    { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(d.ip!)}`) },
  ] });

  // ---- drag a saved session onto a folder (or the Saved heading for the top level) ----
  const dragProps = (s: Saved) => ({ draggable: true, onDragStart: (e: DragEvent) => { e.dataTransfer.setData("nt/session", s.id); e.dataTransfer.effectAllowed = "move"; } });
  const dropProps = (folder: string) => ({
    onDragOver: (e: DragEvent) => { if (e.dataTransfer.types.includes("nt/session")) { e.preventDefault(); setDropOn(folder); } },
    onDragLeave: () => setDropOn((x) => (x === folder ? null : x)),
    onDrop: (e: DragEvent) => {
      e.preventDefault(); setDropOn(null);
      const s = saved.sessions.find((x) => x.id === e.dataTransfer.getData("nt/session"));
      if (s && s.folder !== folder) move(s, folder);
    },
  });
  const rowKeys = (open: () => void, edit: () => void) => ({
    tabIndex: 0,
    onKeyDown: (e: KeyboardEvent) => { if (e.key === "Enter") { e.preventDefault(); open(); } else if (e.key === " ") { e.preventDefault(); edit(); } },
  });

  const savedRow = (s: Saved) => (
    <div key={s.id} role="treeitem" aria-selected={selected === s.id} className={`cx-row${selected === s.id ? " on" : ""}`} title={`${PROTO_LABEL[s.proto]} ${addr(s)}${s.notes ? `\n${s.notes}` : ""}`}
      onClick={() => load(s, s)} onDoubleClick={() => launch(s, s)} {...rowKeys(() => launch(s, s), () => load(s, s))} {...dragProps(s)} {...ctxMenu(() => savedMenu(s))}>
      <Icon name={PROTO_ICON[s.proto]} size={16} />
      <span className="grow">
        <span className="cx-name ellipsis">{s.name}{liveHosts.has(s.host.toLowerCase()) && <span className="cx-live" title="A terminal to this host is open" />}</span>
        <span className="cx-sub mono ellipsis">{addr(s)}</span>
      </span>
      <button type="button" className="cx-go" aria-label={`Connect to ${s.name}`} title="Connect" onClick={(e) => { e.stopPropagation(); launch(s, s); }}><Icon name="play" size={13} /></button>
    </div>
  );

  const folderName = (f: string) => renaming === f
    ? <input className="input cx-inline" autoFocus defaultValue={f} aria-label="Folder name" onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === "Escape") setRenaming(null);
          if (e.key === "Enter") { const v = (e.target as HTMLInputElement).value.trim(); setRenaming(null); if (v && v !== f) act(() => put("/api/session-folders", { old: f, new: v }).then(reload), "Folder renamed"); }
        }} onBlur={() => setRenaming(null)} />
    : <span className="cx-name ellipsis">{f}</span>;

  const empty = saved.sessions.length === 0;
  return (
    <aside className="card cx-tree" aria-label="Sessions">
      <Search value={q} onChange={setQ} placeholder="Find a session, host or device" />
      <div className="cx-scroll" role="tree">
        <Section id="saved" title="Saved sessions" count={saved.sessions.length} folds={folds} setFold={setFold} drop={dropOn === "" } dropProps={dropProps("")}
          actions={<button type="button" className="cx-hbtn" title="New folder" aria-label="New folder" onClick={(e) => { e.stopPropagation(); setNewFolder(""); }}><Icon name="plus" size={13} /></button>}>
          {newFolder !== null && (
            <div className="cx-row"><Icon name="folder" size={16} />
              <input className="input cx-inline" autoFocus placeholder="Folder name" aria-label="New folder name" value={newFolder} onChange={(e) => setNewFolder(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Escape") setNewFolder(null);
                  if (e.key === "Enter" && newFolder.trim()) { const v = newFolder.trim(); setNewFolder(null); act(() => post("/api/session-folders", { name: v }).then(reload), `Folder ${v} added`); }
                }} onBlur={() => setNewFolder(null)} /></div>
          )}
          {folders.map((f) => {
            const list = byFolder.get(f) || [];
            const closed = !n && folds[`f:${f}`];
            return (
              <div key={f} role="group">
                <div role="treeitem" aria-expanded={!closed} className={`cx-row cx-folder${dropOn === f ? " drop" : ""}`} tabIndex={0}
                  onClick={() => setFold(`f:${f}`, !closed)} onDoubleClick={() => setRenaming(f)}
                  onKeyDown={(e) => { if (e.key === "F2") setRenaming(f); if (e.key === "Enter") setFold(`f:${f}`, !closed); }}
                  {...dropProps(f)} {...ctxMenu(() => folderMenu(f))}>
                  <Icon name="chev" size={13} /><Icon name="folder" size={16} /><span className="grow">{folderName(f)}</span><span className="cx-count">{list.length}</span>
                </div>
                {!closed && <div className="cx-kids">{list.map(savedRow)}
                  {list.length === 0 && <div className="cx-hint">Drag sessions here</div>}</div>}
              </div>
            );
          })}
          {loose.map(savedRow)}
          {empty && !n && <div className="cx-hint">Fill in a connection and choose Save session, or right-click a recent connection. Sessions keep the address, user and options, never the password.</div>}
          {!empty && n && sessions.length === 0 && <div className="cx-hint">No saved session matches.</div>}
        </Section>

        <Section id="recent" title="Recent" count={quick.recent.length} folds={folds} setFold={setFold}>
          {recent.map((r) => {
            const c = fromRecent(r);
            return (
              <div key={r.host} role="treeitem" className="cx-row" title={`${PROTO_LABEL[c.proto]} ${addr(c)}, ${new Date(r.ts * 1000).toLocaleString()}`}
                onClick={() => load(c)} onDoubleClick={() => launch(c)} {...rowKeys(() => launch(c), () => load(c))} {...ctxMenu(() => recentMenu(r))}>
                <Icon name={PROTO_ICON[c.proto]} size={16} />
                <span className="grow">
                  <span className="cx-name ellipsis mono">{addr(c)}{isPinned(r.host) && <Icon name="pin" size={12} />}</span>
                  <span className="cx-sub ellipsis">{PROTO_LABEL[c.proto]} · {since(r.ts)}</span>
                </span>
                <button type="button" className="cx-go" aria-label={`Connect to ${r.host}`} title="Connect" onClick={(e) => { e.stopPropagation(); launch(c); }}><Icon name="play" size={13} /></button>
              </div>
            );
          })}
          {quick.recent.length === 0 && <div className="cx-hint">Connections you open show up here.</div>}
        </Section>

        <Section id="devices" title="Devices" count={devices.length} folds={folds} setFold={setFold} defaultClosed={!empty}>
          {devs.map((d) => (
            <div key={d.id} role="treeitem" className="cx-row" title={`${deviceName(d)} ${d.ip}${d.owned ? " · Known" : ""}`}
              onClick={() => load({ proto: "ssh", host: d.ip!, port: 22, user: "" })} {...rowKeys(() => load({ proto: "ssh", host: d.ip!, port: 22, user: "" }), () => {})} {...ctxMenu(() => deviceMenu(d))}>
              <Icon name={deviceIcon(d)} size={16} />
              <span className="grow"><span className="cx-name ellipsis">{deviceName(d)}</span><span className="cx-sub mono ellipsis">{d.ip}{d.owned ? " · Known" : ""}</span></span>
            </div>
          ))}
          {devices.length === 0 && <div className="cx-hint">Run a discovery to fill this list, or type any address in the form.</div>}
        </Section>
      </div>
    </aside>
  );
}

function Section({ id, title, count, folds, setFold, children, actions, defaultClosed, drop, dropProps }: {
  id: string; title: string; count: number; folds: Record<string, boolean>; setFold: (k: string, v: boolean) => void; children: ReactNode;
  actions?: ReactNode; defaultClosed?: boolean; drop?: boolean; dropProps?: object;
}) {
  const closed = folds[id] ?? !!defaultClosed;
  return (
    <section className="cx-sec">
      <div className={`cx-sechead${drop ? " drop" : ""}`} role="button" tabIndex={0} aria-expanded={!closed} onClick={() => setFold(id, !closed)}
        onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setFold(id, !closed); } }} {...dropProps}>
        <Icon name="chev" size={13} /><span className="grow">{title}</span><span className="cx-count">{count}</span>{actions}
      </div>
      {!closed && <div className="cx-secbody">{children}</div>}
    </section>
  );
}
