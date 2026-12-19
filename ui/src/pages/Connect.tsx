import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { api, del, Device, post, put, wsUrl } from "../api";
import { useApp } from "../App";
import { Icon } from "../icons";
import { ctxMenu, MenuSpec } from "../menu";
import { refreshQuick, useQuick } from "../quick";
import { SerialPanel } from "../serial";
import { addr, Conn, DEFAULT_PORT, fromRecent, Proto, PROTO_ICON, PROTO_LABEL, Saved, SavedState, SessionTree } from "../sessiontree";
import { Btn, Chip, PageHead, Segmented, Tile } from "../ui";

interface Key { id: string; name: string; source: string; type: string; fingerprint: string; public: string }
interface Algos { ciphers: string[]; macs: string[]; kex: string[]; presets: Record<string, { label: string }>; key_types: Record<string, string> }
/** An open terminal tab. conn is how it was opened, so the tab can reconnect or be duplicated. */
interface Sess { id: string; title: string; detail: string; closed?: boolean; kind?: string; conn?: Conn; savedId?: string }
interface SavedCred { id: string; proto: "ssh" | "smb"; host: string; port: number; user: string }
interface Creds { store: string; secure: boolean; saved: SavedCred[] }
interface Secrets { password: string; passphrase: string; savePw: boolean; remember: boolean }
const NO_SECRETS: Secrets = { password: "", passphrase: "", savePw: false, remember: false };
const NEW = "new"; // the "New connection" tab

// ---- terminal sessions live outside the page, so they survive moving around the app ----
let sessions: Sess[] = [];
let active: string = NEW;
const subs = new Set<() => void>();
const notify = () => subs.forEach((f) => f());
const terms = new Map<string, Terminal>(); // live xterm instances, so "Clear screen" can reach them
const setActive = (id: string) => { active = id; notify(); };
/** Drop the tabs of sessions that have already ended. Live connections are left alone. */
function clearClosedSessions() {
  sessions = sessions.filter((s) => !s.closed);
  if (active !== NEW && !sessions.some((s) => s.id === active)) active = sessions[sessions.length - 1]?.id ?? NEW;
  notify();
}
/** Add a tab (or replace one, when reconnecting) and show it. */
export function addSession(s: Sess, replace?: string) {
  const i = replace ? sessions.findIndex((x) => x.id === replace) : -1;
  sessions = i >= 0 ? sessions.map((x, j) => (j === i ? s : x)) : [...sessions.filter((x) => x.id !== s.id), s];
  active = s.id; notify();
}
async function closeSession(id: string) {
  await del(`/api/ssh/sessions/${id}`).catch(() => {});
  const i = sessions.findIndex((s) => s.id === id);
  sessions = sessions.filter((s) => s.id !== id);
  if (active === id) active = sessions[Math.min(i, sessions.length - 1)]?.id ?? NEW;
  notify();
}
/** End the connection but keep its tab, so the output stays readable and Reconnect works. */
async function disconnectSession(id: string) {
  await del(`/api/ssh/sessions/${id}`).catch(() => {});
  const s = sessions.find((x) => x.id === id);
  if (!s || s.closed) return;
  terms.get(id)?.write("\r\n\x1b[90m[disconnected]\x1b[0m\r\n");
  sessions = sessions.map((x) => x.id === id ? { ...x, closed: true } : x); notify();
}
function useSessions() {
  const [, set] = useState(0);
  useEffect(() => { const f = () => set((n) => n + 1); subs.add(f); return () => { subs.delete(f); }; }, []);
  return { sessions, active };
}

function TermView({ sess, shown }: { sess: Sess; shown: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const termRef = useRef<{ term: Terminal; fit: FitAddon; ws: WebSocket } | null>(null);

  useEffect(() => {
    const term = new Terminal({ cursorBlink: true, fontFamily: '"Cascadia Mono", Consolas, monospace', fontSize: 13,
      theme: { background: "#080B0F", foreground: "#D6DEE6", cursor: "#5B9BFF", selectionBackground: "#26476F" }, scrollback: 5000 });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(ref.current!);
    const ws = new WebSocket(wsUrl(`/api/ssh/sessions/${sess.id}/ws`));
    const sendSize = () => { try { fit.fit(); } catch { /* hidden */ } if (ws.readyState === 1) ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows })); };
    ws.onopen = sendSize;
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.type === "data") term.write(Uint8Array.from(atob(m.data), (c) => c.charCodeAt(0)));
      if (m.type === "closed" && !sessions.find((s) => s.id === sess.id)?.closed) { term.write("\r\n\x1b[90m[connection closed]\x1b[0m\r\n"); sessions = sessions.map((s) => s.id === sess.id ? { ...s, closed: true } : s); notify(); }
    };
    term.onData((d) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: "data", data: d })); });
    const ro = new ResizeObserver(() => sendSize());
    ro.observe(ref.current!);
    termRef.current = { term, fit, ws };
    terms.set(sess.id, term);
    return () => { terms.delete(sess.id); ro.disconnect(); ws.close(); term.dispose(); };
  }, [sess.id]);

  useEffect(() => { if (shown) setTimeout(() => { try { termRef.current?.fit.fit(); } catch { /* */ } termRef.current?.term.focus(); }, 30); }, [shown]);

  return <div ref={ref} className="term cx-term" style={{ display: shown ? "block" : "none", padding: 0 }} />;
}

const PROTOS: Proto[] = ["ssh", "rdp", "web", "smb", "telnet", "serial"];
function parseArg(arg?: string): { proto?: Proto; host: string; port?: number } {
  const parts = (arg || "").split("/");
  if (parts.length >= 2 && PROTOS.includes(parts[0] as Proto)) return { proto: parts[0] as Proto, host: parts[1], port: Number(parts[2]) || undefined };
  return { host: arg || "" };
}

// ---- the page ----
export default function Connect({ arg }: { arg?: string }) {
  const { toast, go } = useApp();
  const { sessions: open, active: on } = useSessions();
  const quick = useQuick();
  const [proto, setProto] = useState<Proto>("ssh");
  // arg is saved:<id>, a host, or proto/host/port from a port-based Connect button (e.g. rdp/192.168.1.20/3389)
  const [host, setHost] = useState(arg && !arg.startsWith("saved:") ? parseArg(arg).host : "");
  const [port, setPort] = useState<number>(22);
  const [user, setUser] = useState(localStorage.getItem("nt-ssh-user") || "");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [savePw, setSavePw] = useState(false);
  const [creds, setCreds] = useState<Creds | null>(null);
  const [auth, setAuth] = useState("password");
  const [keyId, setKeyId] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [encryption, setEncryption] = useState("modern");
  const [custom, setCustom] = useState<{ ciphers: string[]; macs: string[]; kex: string[] }>({ ciphers: [], macs: [], kex: [] });
  const [inWindow, setInWindow] = useState(false);
  const [scheme, setScheme] = useState("https");
  const [telnet, setTelnet] = useState({ mode: "telnet", newline: "crlf" });
  const [rdp, setRdp] = useState({ fullscreen: false, admin: false, remember: false });
  const [busy, setBusy] = useState(false);
  const [trust, setTrust] = useState<any>(null);
  const [keys, setKeys] = useState<Key[]>([]);
  const [algos, setAlgos] = useState<Algos | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [saved, setSaved] = useState<SavedState>({ sessions: [], folders: [] });
  const [editing, setEditing] = useState<Saved | null>(null);     // the saved session loaded in the form
  const [saveBox, setSaveBox] = useState<{ name: string; folder: string; newFolder: string } | null>(null);
  const [shares, setShares] = useState<any[] | null>(null);
  const [mounts, setMounts] = useState<any[]>([]);
  const [newKey, setNewKey] = useState<{ name: string; type: string; passphrase: string } | null>(null);
  const pwRef = useRef<HTMLInputElement>(null);

  const loadKeys = useCallback(() => api<Key[]>("/api/keys").then(setKeys).catch(() => {}), []);
  const loadMounts = useCallback(() => api<any[]>("/api/smb/mounts").then(setMounts).catch(() => {}), []);
  const loadCreds = useCallback(() => api<Creds>("/api/credentials").then(setCreds).catch(() => {}), []);
  const loadSaved = useCallback(() => api<SavedState>("/api/saved-sessions").then(setSaved).catch(() => {}), []);
  useEffect(() => {
    loadKeys(); loadMounts(); loadCreds(); loadSaved();
    api<Algos>("/api/ssh/algorithms").then(setAlgos).catch(() => {});
    api<Device[]>("/api/devices").then((d) => setDevices(d.filter((x) => x.ip))).catch(() => {});
    // Favorites used to live in this browser only. Move them into saved sessions once.
    let old: any[] = [];
    try { old = JSON.parse(localStorage.getItem("nt-favorites") || "[]"); } catch { /* */ }
    if (old.length) post("/api/saved-sessions/import", { sessions: old }).then((r) => {
      localStorage.removeItem("nt-favorites"); loadSaved();
      if (r.imported) toast(`Moved ${r.imported} favorite${r.imported === 1 ? "" : "s"} into Saved sessions`);
    }).catch(() => {});
  }, [loadKeys, loadMounts, loadCreds, loadSaved]);

  const err = (e: any) => toast(e.message, "bad");
  const act = (fn: () => Promise<any>, ok?: string) => fn().then(() => ok && toast(ok)).catch(err);

  // ---- the form as a Conn, and back ----
  const formConn = (): Conn => ({ proto, host: host.trim(), port, user: user.trim(), auth, key_id: keyId, encryption,
    ...(encryption === "custom" ? custom : {}), scheme, window: inWindow, telnet_mode: telnet.mode, newline: telnet.newline,
    fullscreen: rdp.fullscreen, admin: rdp.admin });
  const applyConn = (c: Conn) => {
    setProto(c.proto); setHost(c.host); setPort(c.port || DEFAULT_PORT[c.proto]); setUser(c.user || ""); setAuth(c.auth || "password");
    setKeyId(c.key_id || ""); setEncryption(c.encryption || "modern");
    setCustom({ ciphers: c.ciphers || [], macs: c.macs || [], kex: c.kex || [] }); setScheme(c.scheme || "https"); setInWindow(!!c.window);
    setTelnet({ mode: c.telnet_mode || "telnet", newline: c.newline || "crlf" }); setRdp((r) => ({ ...r, fullscreen: !!c.fullscreen, admin: !!c.admin }));
    setShares(null); setTrust(null); setPassword(""); setPassphrase(""); setShowPw(false); setSavePw(false); setNewKey(null);
  };
  const pickProto = (p: Proto) => { setProto(p); setPort(p === "web" ? (scheme === "https" ? 443 : 80) : DEFAULT_PORT[p]); setShares(null); setTrust(null); };

  // Open from a link: connect/saved:<id> loads a saved session; connect/<host> fills the address,
  // and the protocol, port and user of the last connection to that host, if there was one.
  const [argDone, setArgDone] = useState("");
  useEffect(() => {
    if (!arg || argDone === arg) return;
    if (arg.startsWith("saved:")) {
      const s = saved.sessions.find((x) => x.id === arg.slice(6));
      if (s) { applyConn(s); setEditing(s); setActive(NEW); setArgDone(arg); }
      return;
    }
    const p = parseArg(arg);
    if (p.proto) {   // proto/host/port from a port's Connect button: that exact service, not the last connection
      applyConn({ proto: p.proto, host: p.host, port: p.port || DEFAULT_PORT[p.proto], user });
      setEditing(null); setActive(NEW); setArgDone(arg);
      return;
    }
    const r = quick.recent.find((x) => x.host === arg.toLowerCase());
    if (r) applyConn(fromRecent(r)); else { setHost(arg); setShares(null); }
    setEditing(null); setActive(NEW);
    if (r || quick.recent.length) setArgDone(arg); // wait for the recent list once before settling on the bare address
  }, [arg, saved, quick.recent]);

  // Which connection a saved password would belong to (SSH with a password in the built-in terminal, or file shares).
  const credFor = (c: Conn) => {
    const k = c.proto === "ssh" && (c.auth || "password") === "password" && !c.window ? { proto: "ssh" as const, port: c.port }
      : c.proto === "smb" && c.user.trim() ? { proto: "smb" as const, port: 445 } : null;
    const s = k && creds?.saved.find((x) => x.proto === k.proto && x.port === k.port
      && x.host === c.host.trim().toLowerCase().replace(/^\[|\]$/g, "") && x.user === c.user.trim());
    return { key: k, saved: s || undefined };
  };
  const { key: credKey, saved: savedCred } = credFor({ proto, host, port, user, auth, window: inWindow });
  /** Forget the typed secrets as soon as they have done their job. */
  const wipeSecrets = () => { setPassword(""); setPassphrase(""); setShowPw(false); };
  const afterSave = (note?: string) => { if (note) { toast(note, note.startsWith("Connected, but") ? "bad" : undefined); loadCreds(); } };
  const forget = async (c: SavedCred) => {
    try { await del(`/api/credentials?id=${encodeURIComponent(c.id)}`); toast("Saved password removed"); loadCreds(); } catch (x: any) { err(x); }
  };
  /** Clear: put every field back to its default and drop the results (share list, host-key prompt, ended terminal tabs). */
  const clearForm = () => {
    applyConn({ proto, host: "", port: proto === "web" ? 443 : DEFAULT_PORT[proto], user: "" });
    setRdp({ fullscreen: false, admin: false, remember: false }); setEditing(null); setSaveBox(null);
    clearClosedSessions();
  };
  const newConnection = () => { clearForm(); setActive(NEW); setTimeout(() => document.querySelector<HTMLInputElement>(".cx-form input[name=nt-host]")?.focus(), 30); };

  /** Open a connection. Terminals become tabs; Remote Desktop, web pages and SSH windows open outside the app. */
  const run = async (c: Conn, s: Secrets, opts: { accept?: { fingerprint: string }; savedId?: string; replace?: string; title?: string } = {}) => {
    if (!c.host) { toast("Enter an IP address or host name", "bad"); return false; }
    const useSaved = !!credFor(c).saved && !s.password;
    localStorage.setItem("nt-ssh-user", c.user);
    setBusy(true);
    try {
      if (c.proto === "ssh" && !c.window) {
        const enc = c.encryption === "custom" ? { encryption: "custom", ciphers: c.ciphers || [], macs: c.macs || [], kex: c.kex || [] } : { encryption: c.encryption || "modern" };
        const r = await post("/api/ssh/sessions", { host: c.host, port: c.port, username: c.user, auth: c.auth || "password", password: s.password, key_id: c.key_id || "",
          passphrase: s.passphrase, ...enc, trust: opts.accept ? "accept" : "ask", fingerprint: opts.accept?.fingerprint || "",
          save_password: s.savePw && (c.auth || "password") === "password", use_saved: useSaved });
        if (r.host_key) { applyConn(c); setTrust({ ...r.host_key, savedId: opts.savedId, replace: opts.replace }); setActive(NEW); return false; }
        setTrust(null); wipeSecrets(); afterSave(r.saved_note);
        addSession({ id: r.id, title: opts.title || r.title, detail: r.detail, conn: c, savedId: opts.savedId }, opts.replace);
      } else if (c.proto === "ssh") {
        const r = await post("/api/connect", { kind: "ssh_window", host: c.host, port: c.port, user: c.user, key_id: c.auth === "key" ? c.key_id : "",
          ciphers: c.encryption === "custom" ? c.ciphers || [] : [], kex: c.encryption === "custom" ? c.kex || [] : [] });
        toast(`Opened a terminal window: ${r.opened}`);
      } else if (c.proto === "telnet") {
        const r = await post("/api/telnet/sessions", { host: c.host, port: c.port, mode: c.telnet_mode || "telnet", newline: c.newline || "crlf" });
        addSession({ id: r.id, title: opts.title || r.title, detail: r.detail, kind: "telnet", conn: c, savedId: opts.savedId }, opts.replace);
      } else if (c.proto === "rdp") {
        await post("/api/connect", { kind: "rdp", host: c.host, port: c.port, user: c.user, password: s.password, fullscreen: !!c.fullscreen, admin: !!c.admin, remember: s.remember });
        wipeSecrets();
        toast(s.remember && s.password ? "Remote Desktop is opening. The password is saved in Windows Credential Manager." : "Remote Desktop is opening");
      } else if (c.proto === "web") {
        const r = await post("/api/connect", { kind: "web", host: c.host, port: c.port, scheme: c.scheme || "https" });
        toast(`Opened ${r.opened}`);
      } else if (c.proto === "smb") {
        setShares(await post("/api/smb/shares", { host: c.host, user: c.user, password: s.password, save_password: s.savePw, use_saved: useSaved }));
        // Mounting needs the password again. If it was just saved, the saved copy is used, so the field can go now;
        // otherwise it is wiped as soon as a share is mounted.
        if (s.savePw && s.password && c.user) { wipeSecrets(); loadCreds(); }
      }
      if (opts.savedId) post(`/api/saved-sessions/${opts.savedId}/used`, {}).then(loadSaved).catch(() => {});
      refreshQuick();
      return true;
    } catch (x: any) { err(x); return false; } finally { setBusy(false); }
  };

  const connect = (e?: FormEvent, accept?: { fingerprint: string }) => {
    e?.preventDefault();
    run(formConn(), { password, passphrase, savePw, remember: rdp.remember }, { accept, savedId: accept ? trust?.savedId : editing?.id, replace: accept ? trust?.replace : undefined, title: editing && !changed ? editing.name : undefined });
  };

  /** Connect straight from the list. When a password is needed and none is saved, the form opens with the cursor in it. */
  const launch = (c: Conn, s?: Saved, replace?: string) => {
    const needsPw = (c.proto === "ssh" && (c.auth || "password") === "password" && !c.window && !credFor(c).saved)
      || (c.proto === "smb" && !!c.user && !credFor(c).saved);
    if (needsPw) {
      applyConn(c); setEditing(s || null); setActive(NEW);
      setTimeout(() => pwRef.current?.focus(), 40);
      toast(`Type the password for ${addr(c)} to connect`);
      return;
    }
    if (c.proto === "smb") { applyConn(c); setEditing(s || null); setActive(NEW); }
    run(c, NO_SECRETS, { savedId: s?.id, replace, title: s?.name });
  };
  const load = (c: Conn, s?: Saved) => { applyConn(c); setEditing(s || null); setSaveBox(null); setActive(NEW); };
  const openSaveBox = (c?: Conn) => {
    if (c) { applyConn(c); setEditing(null); setActive(NEW); }
    const cc = c || formConn();
    setSaveBox({ name: editing && !c ? editing.name : `${PROTO_LABEL[cc.proto]} ${addr(cc)}`, folder: editing && !c ? editing.folder : "", newFolder: "" });
  };
  const saveSession = async (asNew: boolean) => {
    if (!saveBox) return;
    const folder = saveBox.folder === "\u0000new" ? saveBox.newFolder.trim() : saveBox.folder;
    const body = { ...formConn(), name: saveBox.name.trim(), folder, notes: editing?.notes };
    try {
      const s: Saved = asNew || !editing ? await post("/api/saved-sessions", body) : await put(`/api/saved-sessions/${editing.id}`, body);
      setEditing(s); setSaveBox(null); loadSaved();
      toast(asNew || !editing ? `Saved "${s.name}". Passwords are never part of a saved session; tick Save password when connecting to keep one.` : "Session updated");
    } catch (x: any) { err(x); }
  };

  const mount = async (share: string) => {
    try {
      const r = await post("/api/smb/mounts", { host: host.trim(), user, password, share, open: true, save_password: savePw, use_saved: !!savedCred && !password });
      wipeSecrets();
      toast(`Mounted ${r.remote} as ${r.letter}`); loadMounts(); afterSave(r.saved_note);
    } catch (x: any) { err(x); }
  };

  const toggle = (kind: "ciphers" | "macs" | "kex", a: string) =>
    setCustom((c) => ({ ...c, [kind]: c[kind].includes(a) ? c[kind].filter((x) => x !== a) : [...c[kind], a] }));

  const liveHosts = useMemo(() => new Set(open.filter((s) => !s.closed && s.conn).map((s) => s.conn!.host.toLowerCase())), [open]);
  const cur = open.find((s) => s.id === on);
  const showNew = !cur;
  const changed = !!editing && connKey(formConn()) !== connKey(editing);

  const tabMenu = (s: Sess): MenuSpec => ({ label: `Tab ${s.title}`, head: s.title, width: 240, items: [
    s.conn && { icon: "refresh", label: s.closed ? "Reconnect" : "Open another", onClick: () => launch(s.conn!, saved.sessions.find((x) => x.id === s.savedId), s.closed ? s.id : undefined) },
    s.conn && !s.savedId && { icon: "star", label: "Save as session", onClick: () => openSaveBox(s.conn) },
    { icon: "x", label: "Clear screen", onClick: () => terms.get(s.id)?.clear() },
    "-",
    !s.closed && { icon: "x", label: "Disconnect", onClick: () => disconnectSession(s.id) },
    { icon: "x", label: "Close", hint: "Middle-click", onClick: () => closeSession(s.id) },
    open.length > 1 && { icon: "x", label: "Close the others", onClick: () => open.filter((x) => x.id !== s.id).forEach((x) => closeSession(x.id)) },
    open.some((x) => x.closed) && { icon: "x", label: "Close ended tabs", onClick: clearClosedSessions },
  ] });

  return (
    <div className="page">
      <PageHead title="Connect" sub="Saved sessions, recent connections and open terminals in one place. Passwords are cleared once you connect, unless you choose to save them.">
        <Btn kind="primary" icon="plus" onClick={newConnection}>New connection</Btn>
      </PageHead>
      <div className="cx-work">
          <div className="tabs cx-tabs" role="tablist" aria-label="Open sessions">
            <button role="tab" aria-selected={showNew} className={showNew ? "on" : ""} onClick={() => setActive(NEW)} title="The connection form">
              <Icon name={editing ? "edit" : "plus"} size={16} />{editing ? editing.name : "New connection"}
            </button>
            {open.map((s) => (
              <button key={s.id} role="tab" aria-selected={s.id === on} className={s.id === on ? "on" : ""} onClick={() => setActive(s.id)}
                onAuxClick={(e) => { if (e.button === 1) { e.preventDefault(); closeSession(s.id); } }} title={s.conn ? `${PROTO_LABEL[s.conn.proto]} ${addr(s.conn)}` : s.title} {...ctxMenu(() => tabMenu(s))}>
                <span className={`cx-dot${s.closed ? " off" : ""}`} aria-hidden />
                <Icon name={s.kind === "serial" ? "terminal" : PROTO_ICON[s.kind || "ssh"]} size={16} />{s.title}{s.closed && <Chip tone="bad" sm>ended</Chip>}
                <span className="x" role="button" aria-label={`Close ${s.title}`} onClick={(e) => { e.stopPropagation(); closeSession(s.id); }}>✕</span>
              </button>
            ))}
          </div>

          {cur && <TermBar cur={cur} keys={keys} onReconnect={() => cur.conn && launch(cur.conn, saved.sessions.find((x) => x.id === cur.savedId), cur.id)}
            onSave={cur.conn && !cur.savedId ? () => openSaveBox(cur.conn) : undefined} />}
          <div className="cx-terms" style={{ display: cur ? "block" : "none" }}>
            {open.map((s) => <TermView key={s.id} sess={s} shown={s.id === on} />)}
          </div>

          {showNew && <div className="cx">
          <SessionTree saved={saved} quick={quick} devices={devices} selected={editing?.id ?? null} liveHosts={liveHosts}
            actions={{ launch, load, saveAs: openSaveBox, reload: loadSaved, act, go }} />
          <div className="cx-work">
          <section className="card cx-form">
            <div className="cx-formhead">
              <Segmented value={proto} onChange={(v) => pickProto(v as Proto)} items={(["ssh", "rdp", "web", "smb", "telnet", "serial"] as Proto[]).map((p) => ({ value: p, label: PROTO_LABEL[p] }))} />
              {editing && <span className="muted ellipsis" style={{ fontSize: "var(--fs-caption)" }} title="Changes are kept for this connection only, until you choose Save changes">
                Saved session{editing.folder ? ` in ${editing.folder}` : ""}{editing.last_used ? `, used ${new Date(editing.last_used * 1000).toLocaleDateString()}` : ""}{changed ? " · edited" : ""}</span>}
            </div>
          {proto === "serial" ? <SerialPanel onOpen={(r) => addSession({ id: r.id, title: r.title, detail: r.detail, kind: "serial" })} /> : <>
          <form onSubmit={connect} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div className="formgrid" style={{ gridTemplateColumns: "minmax(0, 3fr) minmax(90px, 1fr)" }}>
              <label className="field"><span>IP address or host name</span>
                <input className="input mono" name="nt-host" autoComplete="off" required value={host} placeholder="192.168.1.20" onChange={(e) => { setHost(e.target.value); setShares(null); }} />
              </label>
              <label className="field"><span>Port</span>
                <input className="input mono" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} />
              </label>
            </div>

            {proto === "web" && (
              <div className="row"><span className="dim">Protocol</span>
                <Segmented value={scheme} onChange={(v) => { setScheme(v); setPort(v === "https" ? 443 : 80); }} items={[{ value: "https", label: "HTTPS" }, { value: "http", label: "HTTP" }]} /></div>
            )}

            {proto === "telnet" && (
              <>
                <div className="banner warn"><span className="grow"><b>Telnet is not encrypted.</b> Everything you type, the sign-in included, crosses the network as plain text. Use SSH where the device supports it. You sign in inside the terminal, so this app never sees or stores the password.</span></div>
                <div className="formgrid">
                  <label className="field"><span>Mode</span>
                    <select className="input" value={telnet.mode} onChange={(e) => setTelnet({ ...telnet, mode: e.target.value })}>
                      <option value="telnet">Telnet (switches, routers, console servers)</option>
                      <option value="raw">Raw TCP (console server raw ports, no negotiation)</option>
                    </select></label>
                  <label className="field"><span>Enter key sends</span>
                    <select className="input" value={telnet.newline} onChange={(e) => setTelnet({ ...telnet, newline: e.target.value })} disabled={telnet.mode === "raw"}>
                      <option value="crlf">CR LF (standard)</option>
                      <option value="cr">CR only (some older devices)</option>
                    </select></label>
                </div>
              </>
            )}

            {proto !== "web" && proto !== "telnet" && (
              <div className="formgrid">
                <label className="field"><span>User name</span>
                  <input className="input" autoComplete="off" value={user} placeholder={proto === "ssh" ? "root, admin, pi…" : "user or DOMAIN\\user"} onChange={(e) => setUser(e.target.value)} /></label>
                {(proto !== "ssh" || auth === "password") && !(proto === "ssh" && inWindow) && (
                  <label className="field"><span>Password</span>
                    <span className="pw"><input className="input" type={showPw ? "text" : "password"} autoComplete="off" value={password}
                      ref={pwRef} placeholder={savedCred ? "Saved password will be used" : ""} onChange={(e) => setPassword(e.target.value)} />
                      <button type="button" aria-label={showPw ? "Hide password" : "Show password"} onClick={() => setShowPw(!showPw)}><Icon name={showPw ? "eyeoff" : "eye"} size={16} /></button></span>
                  </label>
                )}
              </div>
            )}

            {(credKey || (proto === "smb" && !user.trim())) && (
              <div className="row wrap" style={{ gap: 12 }}>
                <label className="check" title={creds?.secure === false ? `Not on Windows: kept in ${creds.store}` : "Stored for your Windows account on this PC only. The app never shows it again."}>
                  <input type="checkbox" checked={savePw} disabled={!credKey} onChange={(e) => setSavePw(e.target.checked)} />
                  Save password{creds ? ` (${creds.secure ? "Windows Credential Manager" : "this session only"})` : ""}</label>
                {!credKey && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>Enter a user name to save a password for file shares.</span>}
                {savedCred && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>A password is saved for {savedCred.user ? savedCred.user + "@" : ""}{savedCred.host}.
                  {" "}<button type="button" className="linkbtn" onClick={() => forget(savedCred)}>Forget it</button></span>}
              </div>
            )}

            {proto === "ssh" && (
              <>
                <div className="row wrap"><span className="dim" style={{ width: 110 }}>Sign in with</span>
                  <Segmented value={auth} onChange={setAuth} items={[{ value: "password", label: "Password" }, { value: "key", label: "SSH key" }, { value: "agent", label: "SSH agent" }]} /></div>
                {auth === "key" && (
                  <div className="formgrid">
                    <label className="field"><span>Key</span>
                      <select className="input" value={keyId} onChange={(e) => setKeyId(e.target.value)} required>
                        <option value="">Choose a key…</option>
                        {keys.map((k) => <option key={k.id} value={k.id}>{k.name} · {k.type}{k.source === "windows" ? " (from .ssh)" : ""}</option>)}
                      </select></label>
                    {!inWindow && <label className="field"><span>Key passphrase</span>
                      <input className="input" type="password" autoComplete="off" value={passphrase} placeholder="if the key has one" onChange={(e) => setPassphrase(e.target.value)} /></label>}
                    <div style={{ gridColumn: "1 / -1" }}><Btn sm icon="key" onClick={() => setNewKey({ name: "networktools_ed25519", type: "ed25519", passphrase: "" })}>Create a new key</Btn></div>
                  </div>
                )}
                {newKey && (
                  <div className="card" style={{ background: "var(--surface2)", boxShadow: "none" }}>
                    <div className="formgrid">
                      <label className="field"><span>Key name</span><input className="input mono" value={newKey.name} onChange={(e) => setNewKey({ ...newKey, name: e.target.value })} /></label>
                      <label className="field"><span>Type</span>
                        <select className="input" value={newKey.type} onChange={(e) => setNewKey({ ...newKey, type: e.target.value })}>
                          {Object.entries(algos?.key_types || { ed25519: "Ed25519" }).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                        </select></label>
                      <label className="field"><span>Passphrase (recommended)</span><input className="input" type="password" value={newKey.passphrase} onChange={(e) => setNewKey({ ...newKey, passphrase: e.target.value })} /></label>
                    </div>
                    <div className="row" style={{ marginTop: 12 }}>
                      <Btn sm onClick={async () => {
                        try { const k = await post("/api/keys", { name: newKey.name, type: newKey.type, passphrase: newKey.passphrase }); await loadKeys(); setKeyId(k.id); setNewKey(null); toast(`Created ${k.name}. Connect once with a password, then use "Install my key here".`); }
                        catch (x: any) { err(x); }
                      }}>Create key</Btn>
                      <Btn kind="ghost" sm onClick={() => setNewKey(null)}>Cancel</Btn>
                    </div>
                  </div>
                )}
                <div className="formgrid">
                  <label className="field"><span>Encryption</span>
                    <select className="input" value={encryption} onChange={(e) => setEncryption(e.target.value)}>
                      {Object.entries(algos?.presets || {}).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
                      <option value="custom">Custom: choose algorithms</option>
                    </select></label>
                  <label className="field"><span>Open in</span>
                    <select className="input" value={inWindow ? "window" : "app"} onChange={(e) => setInWindow(e.target.value === "window")}>
                      <option value="app">This app (built-in terminal)</option>
                      <option value="window">Windows terminal window (OpenSSH)</option>
                    </select></label>
                </div>
                {encryption === "custom" && algos && (
                  <details className="adv" open>
                    <summary>Algorithms (unticked ones are refused)</summary>
                    {(["ciphers", "macs", "kex"] as const).map((kind) => (
                      <div key={kind} style={{ marginTop: 8 }}>
                        <div className="label">{{ ciphers: "Ciphers", macs: "Integrity (MAC)", kex: "Key exchange" }[kind]}</div>
                        <div className="checklist">{algos[kind].map((a) => (
                          <label key={a} className="check mono"><input type="checkbox" checked={custom[kind].includes(a)} onChange={() => toggle(kind, a)} />{a}</label>))}</div>
                      </div>
                    ))}
                  </details>
                )}
              </>
            )}

            {proto === "rdp" && (
              <div className="row wrap" style={{ gap: 20 }}>
                <label className="check"><input type="checkbox" checked={rdp.fullscreen} onChange={(e) => setRdp({ ...rdp, fullscreen: e.target.checked })} />Full screen</label>
                <label className="check"><input type="checkbox" checked={rdp.admin} onChange={(e) => setRdp({ ...rdp, admin: e.target.checked })} />Admin session</label>
                <label className="check" title="Remote Desktop keeps it under TERMSRV/<host>. Remove it in Control Panel > Credential Manager."><input type="checkbox" checked={rdp.remember} onChange={(e) => setRdp({ ...rdp, remember: e.target.checked })} />Save password (Windows Credential Manager)</label>
              </div>
            )}

            {trust && (
              <div className={`banner ${trust.changed ? "bad" : "accent"}`}>
                <span className="grow">
                  {trust.changed ? <b>Warning: this device's host key has changed. </b> : <b>First connection to {trust.host}. </b>}
                  Its {trust.key_type} key fingerprint is <span className="mono">{trust.fingerprint}</span>.
                  {trust.changed ? " That can mean the device was reset, or that someone is intercepting the connection." : " Trust it to continue."}
                </span>
                {!trust.changed && <Btn kind="primary" sm onClick={() => connect(undefined, { fingerprint: trust.fingerprint })}>Trust and connect</Btn>}
                <Btn kind="ghost" sm onClick={() => setTrust(null)}>Cancel</Btn>
              </div>
            )}


            {saveBox && (
              <div className="cx-savebox">
                <label className="field"><span>Session name</span>
                  <input className="input" autoFocus value={saveBox.name} onChange={(e) => setSaveBox({ ...saveBox, name: e.target.value })}
                    onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); saveSession(false); } if (e.key === "Escape") setSaveBox(null); }} /></label>
                <label className="field"><span>Folder</span>
                  <select className="input" value={saveBox.folder} onChange={(e) => setSaveBox({ ...saveBox, folder: e.target.value })}>
                    <option value="">No folder</option>
                    {saved.folders.map((f) => <option key={f} value={f}>{f}</option>)}
                    <option value={"\u0000new"}>New folder…</option>
                  </select></label>
                {saveBox.folder === "\u0000new" && <label className="field"><span>New folder name</span>
                  <input className="input" value={saveBox.newFolder} placeholder="Lab, Customers, Core switches…" onChange={(e) => setSaveBox({ ...saveBox, newFolder: e.target.value })} /></label>}
                <div className="row" style={{ gridColumn: "1 / -1" }}>
                  <Btn sm kind="primary" icon="check" onClick={() => saveSession(false)} disabled={!host.trim()}>{editing ? "Save changes" : "Save session"}</Btn>
                  {editing && <Btn sm onClick={() => saveSession(true)}>Save as new</Btn>}
                  <Btn sm kind="ghost" onClick={() => setSaveBox(null)}>Cancel</Btn>
                  <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>Address, user and options are saved. Passwords never are.</span>
                </div>
              </div>
            )}

            <div className="row wrap">
              <Btn type="submit" kind="primary" icon={proto === "smb" ? "folder" : "connect"} disabled={busy}>
                {busy ? "Connecting…" : { ssh: "Connect", telnet: "Connect", rdp: "Open Remote Desktop", web: "Open in browser", smb: "List shares" }[proto]}
              </Btn>
              {proto === "smb" && host && <Btn icon="external" onClick={() => post("/api/connect", { kind: "smb", host: host.trim() }).catch(err)}>Open in File Explorer</Btn>}
              {!saveBox && <Btn kind="ghost" icon="star" onClick={() => openSaveBox()} disabled={!host.trim()}>{editing ? (changed ? "Save changes…" : "Edit saved session…") : "Save session…"}</Btn>}
              <Btn kind="ghost" icon="x" onClick={clearForm} title="Reset every field and clear the results. Open connections stay open.">Clear</Btn>
            </div>
          </form>

          {proto === "smb" && shares && (
            <div style={{ marginTop: 20 }}>
              <div className="label">Shares on {host.toUpperCase()}</div>
              {shares.length === 0 && <div className="muted">No shares are visible with these credentials.</div>}
              {shares.filter((s) => s.type === "Disk").map((s) => (
                <div key={s.name} className="list-row">
                  <Tile icon="folder" size={30} />
                  <div className="grow"><b>{s.name}</b><div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{s.comment || "Disk share"}{s.mounted_as ? ` · mounted as ${s.mounted_as}` : ""}</div></div>
                  <Btn sm icon="external" onClick={() => post("/api/open", { path: `\\\\${host.trim()}\\${s.name}` }).catch(err)}>Open</Btn>
                  <Btn sm icon="mount" onClick={() => mount(s.name)}>Mount</Btn>
                </div>
              ))}
            </div>
          )}
          </>}
          </section>

          {mounts.length > 0 && (
            <section className="card">
              <div className="card-head"><h2>Mapped drives</h2></div>
              {mounts.map((m) => (
                <div key={m.letter} className="list-row">
                  <Tile icon="mount" size={28} />
                  <div className="grow"><b>{m.letter}</b> <span className="muted mono" style={{ fontSize: "var(--fs-caption)" }}>{m.remote}</span></div>
                  <Btn sm onClick={() => post("/api/open", { path: m.letter + "\\" }).catch(err)}>Open</Btn>
                  <Btn sm kind="ghost" onClick={async () => { try { await del(`/api/smb/mounts/${m.letter.replace(":", "")}`); loadMounts(); } catch (x: any) { err(x); } }}>Disconnect</Btn>
                </div>
              ))}
            </section>
          )}
          </div>
          </div>}
      </div>
    </div>
  );
}

/** The bar above an open terminal: what the connection uses, and what can be done to it. */
function TermBar({ cur, keys, onReconnect, onSave }: { cur: Sess; keys: Key[]; onReconnect: () => void; onSave?: () => void }) {
  const { toast } = useApp();
  return (
    <div className="cx-termbar">
      <span className="muted mono ellipsis grow" style={{ fontSize: "var(--fs-caption)" }}
        title={cur.kind === "serial" ? "Line settings" : cur.kind === "telnet" ? "Telnet sends everything, passwords included, as plain text" : "Encryption in use"}>{cur.detail}</span>
      {cur.closed && cur.conn && <Btn sm kind="primary" icon="refresh" onClick={onReconnect}>Reconnect</Btn>}
      {!cur.closed && <Btn sm icon="x" title="End this connection. The tab stays open so you can read the output or reconnect." onClick={() => disconnectSession(cur.id)}>Disconnect</Btn>}
      {onSave && <Btn sm kind="ghost" icon="star" onClick={onSave}>Save as session</Btn>}
      <Btn sm kind="ghost" icon="x" title="Clear this terminal's screen and scrollback. The connection stays open."
        onClick={() => { const t = terms.get(cur.id); t?.clear(); t?.focus(); }}>Clear screen</Btn>
      {(cur.kind === "serial" || cur.kind === "telnet") && !cur.closed && <Btn sm title={cur.kind === "telnet" ? "Send a Telnet break (IAC BRK): console servers pass it to the device as a serial break" : "Send a serial break (ROMMON, password recovery, SysRq)"}
        onClick={() => post(`/api/ssh/sessions/${cur.id}/break`, {}).then(() => toast("Break sent")).catch((e) => toast(e.message, "bad"))}>Send break</Btn>}
      {(!cur.kind || cur.kind === "ssh") && !cur.closed && keys.length > 0 && (
        <select className="input" style={{ width: 210, height: 30 }} value="" aria-label="Install a key on this device"
          onChange={async (e) => {
            if (!e.target.value) return;
            try { const r = await post(`/api/ssh/sessions/${cur.id}/install_key`, { key_id: e.target.value }); toast(r.message); }
            catch (err: any) { toast(err.message, "bad"); }
          }}>
          <option value="">Install my key here…</option>
          {keys.map((k) => <option key={k.id} value={k.id}>{k.name} ({k.type})</option>)}
        </select>
      )}
    </div>
  );
}

/** The fields that make two connections the same, with defaults filled in. */
function connKey(c: Conn) {
  return JSON.stringify([c.proto, c.host, c.port, c.user || "", c.auth || "password", c.key_id || "", c.encryption || "modern", c.scheme || "https",
    !!c.window, c.telnet_mode || "telnet", c.newline || "crlf", !!c.fullscreen, !!c.admin]);
}
