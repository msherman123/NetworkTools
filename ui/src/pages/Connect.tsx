import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { api, del, Device, post, wsUrl } from "../api";
import { useApp } from "../App";
import { Icon } from "../icons";
import { SerialPanel } from "../serial";
import { Btn, Chip, deviceIcon, deviceName, PageHead, Search, Segmented, Tabs, Tile } from "../ui";

type Proto = "ssh" | "rdp" | "web" | "smb" | "telnet" | "serial";
interface Key { id: string; name: string; source: string; type: string; fingerprint: string; public: string }
interface Algos { ciphers: string[]; macs: string[]; kex: string[]; presets: Record<string, { label: string }>; key_types: Record<string, string> }
interface Favorite { id: string; label: string; proto: Proto; host: string; port: number; user: string; auth?: string; key_id?: string;
  encryption?: string; scheme?: string; window?: boolean; telnet_mode?: string; newline?: string }
interface Sess { id: string; title: string; detail: string; closed?: boolean; kind?: string }
interface SavedCred { id: string; proto: "ssh" | "smb"; host: string; port: number; user: string }
interface Creds { store: string; secure: boolean; saved: SavedCred[] }

const DEFAULT_PORT: Record<Proto, number> = { ssh: 22, rdp: 3389, web: 443, smb: 445, telnet: 23, serial: 0 };

// ---- terminal sessions live outside the page, so they survive moving around the app ----
let sessions: Sess[] = [];
let active: string | null = null;
const subs = new Set<() => void>();
const notify = () => subs.forEach((f) => f());
const terms = new Map<string, Terminal>(); // live xterm instances, so "Clear screen" can reach them
/** Drop the tabs of sessions that have already ended. Live connections are left alone. */
function clearClosedSessions() {
  sessions = sessions.filter((s) => !s.closed);
  if (active && !sessions.some((s) => s.id === active)) active = sessions[sessions.length - 1]?.id ?? null;
  notify();
}
export function addSession(s: Sess) { sessions = [...sessions.filter((x) => x.id !== s.id), s]; active = s.id; notify(); }
function useSessions() {
  const [, set] = useState(0);
  useEffect(() => { const f = () => set((n) => n + 1); subs.add(f); return () => { subs.delete(f); }; }, []);
  return { sessions, active };
}

export function TerminalHost({ visible }: { visible: boolean }) {
  const { sessions: list, active: on } = useSessions();
  const { toast } = useApp();
  const [keys, setKeys] = useState<Key[]>([]);
  useEffect(() => { if (visible && list.length) api<Key[]>("/api/keys").then(setKeys).catch(() => {}); }, [visible, list.length]);
  if (!list.length) return null;
  const close = async (id: string) => {
    await del(`/api/ssh/sessions/${id}`).catch(() => {});
    sessions = sessions.filter((s) => s.id !== id);
    if (active === id) active = sessions[sessions.length - 1]?.id ?? null;
    notify();
  };
  const cur = list.find((s) => s.id === on);
  return (
    <div style={{ display: visible ? "block" : "none" }}>
      <section className="card" style={{ padding: 0, overflow: "hidden" }}>
        <div className="row" style={{ padding: "0 8px 0 0", borderBottom: "1px solid var(--border)" }}>
          <div className="tabs" role="tablist" style={{ flex: 1, borderBottom: 0 }}>
            {list.map((s) => (
              <button key={s.id} role="tab" aria-selected={s.id === on} className={s.id === on ? "on" : ""} onClick={() => { active = s.id; notify(); }}>
                <Icon name="terminal" size={16} />{s.title}{s.closed && <Chip tone="bad">closed</Chip>}
                <span className="x" role="button" aria-label={`Close ${s.title}`} onClick={(e) => { e.stopPropagation(); close(s.id); }}>✕</span>
              </button>
            ))}
          </div>
          {cur && <span className="muted mono ellipsis" style={{ fontSize: "var(--fs-caption)", maxWidth: 360 }} title={cur.kind === "serial" ? "Line settings" : cur.kind === "telnet" ? "Telnet sends everything, passwords included, as plain text" : "Encryption in use"}>{cur.detail}</span>}
          {cur && <Btn sm kind="ghost" icon="x" title="Clear this terminal's screen and scrollback. The connection stays open."
            onClick={() => { const t = terms.get(cur.id); t?.clear(); t?.focus(); }}>Clear screen</Btn>}
          {(cur?.kind === "serial" || cur?.kind === "telnet") && !cur.closed && <Btn sm title={cur.kind === "telnet" ? "Send a Telnet break (IAC BRK): console servers pass it to the device as a serial break" : "Send a serial break (ROMMON, password recovery, SysRq)"}
            onClick={() => post(`/api/ssh/sessions/${cur.id}/break`, {}).then(() => toast("Break sent")).catch((e) => toast(e.message, "bad"))}>Send break</Btn>}
          {cur && (!cur.kind || cur.kind === "ssh") && keys.length > 0 && (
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
        <div style={{ padding: 8, background: "var(--term)" }}>
          {list.map((s) => <TermView key={s.id} sess={s} shown={visible && s.id === on} />)}
        </div>
      </section>
    </div>
  );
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
      if (m.type === "closed") { term.write("\r\n\x1b[90m[connection closed]\x1b[0m\r\n"); sessions = sessions.map((s) => s.id === sess.id ? { ...s, closed: true } : s); notify(); }
    };
    term.onData((d) => { if (ws.readyState === 1) ws.send(JSON.stringify({ type: "data", data: d })); });
    const ro = new ResizeObserver(() => sendSize());
    ro.observe(ref.current!);
    termRef.current = { term, fit, ws };
    terms.set(sess.id, term);
    return () => { terms.delete(sess.id); ro.disconnect(); ws.close(); term.dispose(); };
  }, [sess.id]);

  useEffect(() => { if (shown) setTimeout(() => { try { termRef.current?.fit.fit(); } catch { /* */ } termRef.current?.term.focus(); }, 30); }, [shown]);

  return <div ref={ref} className="term" style={{ display: shown ? "block" : "none", padding: 0 }} />;
}

const PROTOS: Proto[] = ["ssh", "rdp", "web", "smb", "telnet", "serial"];
function parseArg(arg?: string): { proto?: Proto; host: string; port?: number } {
  const parts = (arg || "").split("/");
  if (parts.length >= 2 && PROTOS.includes(parts[0] as Proto)) return { proto: parts[0] as Proto, host: parts[1], port: Number(parts[2]) || undefined };
  return { host: arg || "" };
}

// ---- the page ----
export default function Connect({ arg }: { arg?: string }) {
  const { toast } = useApp();
  const [proto, setProto] = useState<Proto>("ssh");
  // arg is a host, or proto/host/port from a port-based Connect button (e.g. rdp/192.168.1.20/3389)
  const parsed = parseArg(arg);
  const [host, setHost] = useState(parsed.host);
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
  const [favs, setFavs] = useState<Favorite[]>(() => { try { return JSON.parse(localStorage.getItem("nt-favorites") || "[]"); } catch { return []; } });
  const [shares, setShares] = useState<any[] | null>(null);
  const [mounts, setMounts] = useState<any[]>([]);
  const [newKey, setNewKey] = useState<{ name: string; type: string; passphrase: string } | null>(null);
  const [q, setQ] = useState("");

  const loadKeys = useCallback(() => api<Key[]>("/api/keys").then(setKeys).catch(() => {}), []);
  const loadMounts = useCallback(() => api<any[]>("/api/smb/mounts").then(setMounts).catch(() => {}), []);
  const loadCreds = useCallback(() => api<Creds>("/api/credentials").then(setCreds).catch(() => {}), []);
  useEffect(() => {
    loadKeys(); loadMounts(); loadCreds();
    api<Algos>("/api/ssh/algorithms").then(setAlgos).catch(() => {});
    api<Device[]>("/api/devices").then((d) => setDevices(d.filter((x) => x.ip))).catch(() => {});
  }, [loadKeys, loadMounts]);
  useEffect(() => {
    const p = parseArg(arg);
    if (p.host) setHost(p.host);
    if (p.proto) { setProto(p.proto); setPort(p.port || DEFAULT_PORT[p.proto]); setShares(null); }
  }, [arg]);
  useEffect(() => { localStorage.setItem("nt-favorites", JSON.stringify(favs)); }, [favs]);

  const pickProto = (p: Proto) => { setProto(p); setPort(p === "web" ? (scheme === "https" ? 443 : 80) : DEFAULT_PORT[p]); setShares(null); };
  const err = (e: any) => toast(e.message, "bad");

  // Which connection a saved password would belong to (SSH with a password in the built-in terminal, or file shares).
  const credKey = proto === "ssh" && auth === "password" && !inWindow ? { proto: "ssh" as const, port }
    : proto === "smb" && user.trim() ? { proto: "smb" as const, port: 445 } : null;
  const saved = credKey && creds?.saved.find((c) => c.proto === credKey.proto && c.port === credKey.port
    && c.host === host.trim().toLowerCase().replace(/^\[|\]$/g, "") && c.user === user.trim());
  const useSaved = !!saved && !password;
  /** Forget the typed secrets as soon as they have done their job. */
  const wipeSecrets = () => { setPassword(""); setPassphrase(""); setShowPw(false); };
  const afterSave = (note?: string) => { if (note) { toast(note, note.startsWith("Connected, but") ? "bad" : undefined); loadCreds(); } };
  const forget = async (c: SavedCred) => {
    try { await del(`/api/credentials?id=${encodeURIComponent(c.id)}`); toast("Saved password removed"); loadCreds(); } catch (x: any) { err(x); }
  };
  /** Clear: put every field back to its default and drop the results (share list, host-key prompt, ended terminal tabs). */
  const clearForm = () => {
    setHost(""); setPort(proto === "web" ? 443 : DEFAULT_PORT[proto]); setUser(""); wipeSecrets(); setSavePw(false);
    setAuth("password"); setKeyId(""); setEncryption("modern"); setCustom({ ciphers: [], macs: [], kex: [] }); setInWindow(false);
    setScheme("https"); setTelnet({ mode: "telnet", newline: "crlf" }); setRdp({ fullscreen: false, admin: false, remember: false }); setTrust(null); setShares(null); setNewKey(null);
    clearClosedSessions();
  };

  const connect = async (e?: FormEvent, accept?: { fingerprint: string }) => {
    e?.preventDefault();
    if (!host.trim()) { toast("Enter an IP address or host name", "bad"); return; }
    localStorage.setItem("nt-ssh-user", user);
    setBusy(true);
    try {
      if (proto === "ssh" && !inWindow) {
        const enc = encryption === "custom" ? { encryption: "custom", ...custom } : { encryption };
        const r = await post("/api/ssh/sessions", { host: host.trim(), port, username: user, auth, password, key_id: keyId,
          passphrase, ...enc, trust: accept ? "accept" : "ask", fingerprint: accept?.fingerprint || "",
          save_password: savePw && auth === "password", use_saved: useSaved });
        if (r.host_key) { setTrust(r.host_key); return; }
        setTrust(null);
        wipeSecrets();
        afterSave(r.saved_note);
        addSession({ id: r.id, title: r.title, detail: r.detail });
        window.scrollTo(0, 0);
        document.querySelector(".main")?.scrollTo(0, 0);
      } else if (proto === "ssh") {
        const r = await post("/api/connect", { kind: "ssh_window", host: host.trim(), port, user, key_id: auth === "key" ? keyId : "",
          ciphers: encryption === "custom" ? custom.ciphers : [], kex: encryption === "custom" ? custom.kex : [] });
        toast(`Opened a terminal window: ${r.opened}`);
      } else if (proto === "telnet") {
        const r = await post("/api/telnet/sessions", { host: host.trim(), port, mode: telnet.mode, newline: telnet.newline });
        addSession({ id: r.id, title: r.title, detail: r.detail, kind: "telnet" });
        document.querySelector(".main")?.scrollTo(0, 0);
      } else if (proto === "rdp") {
        await post("/api/connect", { kind: "rdp", host: host.trim(), port, user, password, ...rdp });
        wipeSecrets();
        toast(rdp.remember && password ? "Remote Desktop is opening. The password is saved in Windows Credential Manager." : "Remote Desktop is opening");
      } else if (proto === "web") {
        const r = await post("/api/connect", { kind: "web", host: host.trim(), port, scheme });
        toast(`Opened ${r.opened}`);
      } else {
        setShares(await post("/api/smb/shares", { host: host.trim(), user, password, save_password: savePw, use_saved: useSaved }));
        // Mounting needs the password again. If it was just saved, the saved copy is used, so the field can go now;
        // otherwise it is wiped as soon as a share is mounted.
        if (savePw && password && user.trim()) { wipeSecrets(); loadCreds(); }
      }
    } catch (x: any) { err(x); } finally { setBusy(false); }
  };

  const mount = async (share: string) => {
    try {
      const r = await post("/api/smb/mounts", { host: host.trim(), user, password, share, open: true, save_password: savePw, use_saved: useSaved });
      wipeSecrets();
      toast(`Mounted ${r.remote} as ${r.letter}`); loadMounts(); afterSave(r.saved_note);
    } catch (x: any) { err(x); }
  };

  const saveFav = () => {
    const label = `${proto.toUpperCase()} ${user ? user + "@" : ""}${host}`;
    setFavs((f) => [...f.filter((x) => x.label !== label), { id: Math.random().toString(36).slice(2), label, proto, host, port, user, auth,
      key_id: keyId, encryption, scheme, window: inWindow, telnet_mode: telnet.mode, newline: telnet.newline }]);
    toast("Saved to favorites. Passwords are not part of a favorite; tick \"Save password\" when connecting to keep one.");
  };
  const applyFav = (f: Favorite) => {
    setProto(f.proto); setHost(f.host); setPort(f.port); setUser(f.user); setAuth(f.auth || "password"); setKeyId(f.key_id || "");
    setEncryption(f.encryption || "modern"); setScheme(f.scheme || "https"); setInWindow(!!f.window); setShares(null);
    setTelnet({ mode: f.telnet_mode || "telnet", newline: f.newline || "crlf" });
  };

  const shownDevices = useMemo(() => {
    const n = q.trim().toLowerCase();
    return devices.filter((d) => !n || [d.ip, d.name, d.hostname, d.vendor].some((v) => v && v.toLowerCase().includes(n))).slice(0, 40);
  }, [devices, q]);

  const toggle = (kind: "ciphers" | "macs" | "kex", a: string) =>
    setCustom((c) => ({ ...c, [kind]: c[kind].includes(a) ? c[kind].filter((x) => x !== a) : [...c[kind], a] }));

  return (
    <div className="page">
      <PageHead title="Connect" sub="SSH, Remote Desktop, web, file shares, Telnet and serial consoles on any device. Passwords are cleared once you connect, unless you choose to save them."
        tabs={<Tabs label="Connection type" reorderKey="connect" value={proto} onChange={(v) => pickProto(v as Proto)} items={[
          { id: "ssh", label: "SSH", icon: "terminal" }, { id: "rdp", label: "Remote Desktop", icon: "monitor" }, { id: "web", label: "Web", icon: "globe" }, { id: "smb", label: "File shares", icon: "folder" }, { id: "telnet", label: "Telnet", icon: "terminal" }, { id: "serial", label: "Serial", icon: "terminal" }]} />} />
      <TerminalHost visible />
      <div className="ws" style={{ gridTemplateColumns: "minmax(0, 1fr) minmax(280px, 360px)" }}>
        <section className="card">
          {proto === "serial" ? <SerialPanel onOpen={(r) => { addSession({ id: r.id, title: r.title, detail: r.detail, kind: "serial" }); document.querySelector(".main")?.scrollTo(0, 0); }} /> : <>
          <form onSubmit={connect} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div className="formgrid" style={{ gridTemplateColumns: "minmax(0, 3fr) minmax(90px, 1fr)" }}>
              <label className="field"><span>IP address or host name</span>
                <input className="input mono" list="nt-hosts" required value={host} placeholder="192.168.1.20" onChange={(e) => { setHost(e.target.value); setShares(null); }} />
                <datalist id="nt-hosts">{devices.map((d) => <option key={d.id} value={d.ip!}>{deviceName(d)}</option>)}</datalist>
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
                      placeholder={saved ? "Saved password will be used" : ""} onChange={(e) => setPassword(e.target.value)} />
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
                {saved && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>A password is saved for {saved.user ? saved.user + "@" : ""}{saved.host}.
                  {" "}<button type="button" className="linkbtn" onClick={() => forget(saved)}>Forget it</button></span>}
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

            <div className="row wrap">
              <Btn type="submit" kind="primary" icon={proto === "smb" ? "folder" : "connect"} disabled={busy}>
                {busy ? "Connecting…" : { ssh: "Connect", telnet: "Connect", rdp: "Open Remote Desktop", web: "Open in browser", smb: "List shares" }[proto]}
              </Btn>
              {proto === "smb" && host && <Btn icon="external" onClick={() => post("/api/connect", { kind: "smb", host: host.trim() }).catch(err)}>Open in File Explorer</Btn>}
              <Btn kind="ghost" icon="plus" onClick={saveFav} disabled={!host}>Save as favorite</Btn>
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

        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {favs.length > 0 && (
            <section className="card">
              <div className="card-head"><h2>Favorites</h2></div>
              {favs.map((f) => (
                <div key={f.id} className="list-row">
                  <Tile icon={f.proto === "ssh" || f.proto === "telnet" ? "terminal" : f.proto === "rdp" ? "monitor" : f.proto === "web" ? "globe" : "folder"} size={28} />
                  <button type="button" className="grow ellipsis" onClick={() => applyFav(f)} style={{ background: "none", border: 0, color: "var(--text)", textAlign: "left", cursor: "pointer", padding: 0 }}>{f.label}</button>
                  <button className="iconbtn" style={{ width: 28, height: 28 }} aria-label={`Remove ${f.label}`} onClick={() => setFavs(favs.filter((x) => x.id !== f.id))}><Icon name="trash" size={16} /></button>
                </div>
              ))}
            </section>
          )}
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
          <section className="card">
            <div className="card-head"><h2>Devices</h2><span className="muted">{devices.length}</span></div>
            <Search value={q} onChange={setQ} placeholder="Filter devices" />
            <div style={{ marginTop: 8, maxHeight: 420, overflow: "auto" }}>
              {shownDevices.map((d) => (
                <button key={d.id} type="button" className="list-row" onClick={() => { setHost(d.ip!); setShares(null); }}
                  style={{ width: "100%", background: host === d.ip ? "var(--sel)" : "none", border: 0, borderRadius: 8, padding: "8px", color: "var(--text)", cursor: "pointer", textAlign: "left" }}>
                  <Tile icon={deviceIcon(d)} size={28} tone={d.owned ? "accent" : "neutral"} />
                  <span className="grow"><span className="ellipsis" style={{ display: "block", fontWeight: 600 }}>{deviceName(d)}</span><span className="muted mono" style={{ fontSize: "var(--fs-caption)" }}>{d.ip}</span></span>
                </button>
              ))}
              {devices.length === 0 && <div className="muted">Run a discovery to fill this list, or type any address on the left.</div>}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
