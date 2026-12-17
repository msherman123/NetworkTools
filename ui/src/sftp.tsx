import { DragEvent, FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, del, Device, post } from "./api";
import { useApp } from "./App";
import { size } from "./capture";
import { Icon } from "./icons";
import { ConfirmDialog } from "./manage";
import { FolderInput } from "./recover";
import { Btn, Chip, Collapsible, Segmented, Tile, useDialog } from "./ui";

// Utilities > SFTP / SCP transfer: sign in like Connect > SSH, browse the device's folders, and upload or download.
// Devices with SCP only get path boxes instead of a folder list. The password is cleared as soon as the sign-in works,
// unless "Save password" is ticked (then Windows Credential Manager keeps it, shared with Connect > SSH).

interface Sess { id: string; title: string; host: string; port: number; user: string; mode: "sftp" | "scp"; home: string; detail: string }
interface Entry { name: string; path: string; type: "dir" | "file" | "link"; size: number | null; modified: number; mode: string; link?: boolean; broken?: boolean }
interface Listing { path: string; parent: string | null; entries: Entry[] }
interface Xfer { id: string; direction: "download" | "upload"; remote: string; local: string; size: number | null; done: number; status: string; error: string; speed: number }
interface Key { id: string; name: string; type: string; source: string }
interface SavedCred { id: string; proto: string; host: string; port: number; user: string }

const SID_KEY = "nt-sftp-session";
const FOLDER_KEY = "nt-sftp-folder";
const when = (t: number) => (t ? new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "");

export function SftpPanel() {
  const [sess, setSess] = useState<Sess | null>(null);
  const [folder, setFolder] = useState(localStorage.getItem(FOLDER_KEY) || "");
  useEffect(() => {
    api<{ sessions: Sess[]; default_folder: string }>("/api/sftp/sessions").then((r) => {
      if (!folder) setFolder(r.default_folder);
      const want = sessionStorage.getItem(SID_KEY);
      const s = r.sessions.find((x) => x.id === want);
      if (s) setSess(s);
    }).catch(() => {});
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (folder) localStorage.setItem(FOLDER_KEY, folder); }, [folder]);
  const opened = (s: Sess) => { sessionStorage.setItem(SID_KEY, s.id); setSess(s); };
  const closed = () => { sessionStorage.removeItem(SID_KEY); setSess(null); };
  return sess ? <Browser sess={sess} folder={folder} setFolder={setFolder} onClose={closed} /> : <SignIn onOpen={opened} />;
}

// ---- sign in -----------------------------------------------------------------------------------------
function SignIn({ onOpen }: { onOpen: (s: Sess) => void }) {
  const { toast } = useApp();
  const [host, setHost] = useState("");
  const [port, setPort] = useState(22);
  const [user, setUser] = useState(localStorage.getItem("nt-ssh-user") || "");
  const [auth, setAuth] = useState("password");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [savePw, setSavePw] = useState(false);
  const [keyId, setKeyId] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [encryption, setEncryption] = useState("modern");
  const [protocol, setProtocol] = useState("auto");
  const [keys, setKeys] = useState<Key[]>([]);
  const [presets, setPresets] = useState<Record<string, { label: string }>>({});
  const [devices, setDevices] = useState<Device[]>([]);
  const [saved, setSaved] = useState<SavedCred[]>([]);
  const [trust, setTrust] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const loadCreds = () => api<{ saved: SavedCred[] }>("/api/credentials").then((r) => setSaved(r.saved)).catch(() => {});
  useEffect(() => {
    api<Key[]>("/api/keys").then(setKeys).catch(() => {});
    api<any>("/api/ssh/algorithms").then((a) => setPresets(a.presets || {})).catch(() => {});
    api<Device[]>("/api/devices").then((d) => setDevices(d.filter((x) => x.ip))).catch(() => {});
    loadCreds();
  }, []);
  const savedOne = auth === "password" && saved.find((c) => c.proto === "ssh" && c.port === port
    && c.host === host.trim().toLowerCase().replace(/^\[|\]$/g, "") && c.user === user.trim());
  const wipe = () => { setPassword(""); setPassphrase(""); setShowPw(false); };
  const clear = () => { setHost(""); setPort(22); setUser(""); wipe(); setSavePw(false); setAuth("password"); setKeyId(""); setEncryption("modern"); setProtocol("auto"); setTrust(null); };

  const connect = async (e?: FormEvent, accept?: string) => {
    e?.preventDefault();
    if (!host.trim()) { toast("Enter an IP address or host name", "bad"); return; }
    localStorage.setItem("nt-ssh-user", user);
    setBusy(true);
    try {
      const r = await post<any>("/api/sftp/sessions", { host: host.trim(), port, username: user, auth, password, key_id: keyId, passphrase,
        encryption, protocol, trust: accept ? "accept" : "ask", fingerprint: accept || "", save_password: savePw && auth === "password",
        use_saved: !!savedOne && !password });
      if (r.host_key) { setTrust(r.host_key); return; }
      setTrust(null);
      wipe();
      if (r.saved_note) { toast(r.saved_note, r.saved_note.startsWith("Connected, but") ? "bad" : undefined); loadCreds(); }
      if (r.mode === "scp") toast("This device offers SCP only: type paths to send or fetch files");
      onOpen(r);
    } catch (x: any) { toast(x.message, "bad"); } finally { setBusy(false); }
  };

  return (
    <section className="card">
      <form onSubmit={connect} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div className="formgrid" style={{ gridTemplateColumns: "minmax(0, 3fr) minmax(90px, 1fr)" }}>
          <label className="field"><span>IP address or host name</span>
            <input className="input mono" list="nt-sftp-hosts" required value={host} placeholder="192.168.1.20" onChange={(e) => setHost(e.target.value)} />
            <datalist id="nt-sftp-hosts">{devices.map((d) => <option key={d.id} value={d.ip!}>{d.name || d.hostname || ""}</option>)}</datalist>
          </label>
          <label className="field"><span>Port</span>
            <input className="input mono" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} /></label>
        </div>
        <div className="formgrid">
          <label className="field"><span>User name</span>
            <input className="input" autoComplete="off" value={user} placeholder="admin, root, pi…" onChange={(e) => setUser(e.target.value)} /></label>
          {auth === "password" && (
            <label className="field"><span>Password</span>
              <span className="pw"><input className="input" type={showPw ? "text" : "password"} autoComplete="off" value={password}
                placeholder={savedOne ? "Saved password will be used" : ""} onChange={(e) => setPassword(e.target.value)} />
                <button type="button" aria-label={showPw ? "Hide password" : "Show password"} onClick={() => setShowPw(!showPw)}><Icon name={showPw ? "eyeoff" : "eye"} size={16} /></button></span>
            </label>
          )}
          {auth === "key" && (
            <>
              <label className="field"><span>Key</span>
                <select className="input" value={keyId} required onChange={(e) => setKeyId(e.target.value)}>
                  <option value="">Choose a key…</option>
                  {keys.map((k) => <option key={k.id} value={k.id}>{k.name} · {k.type}{k.source === "windows" ? " (from .ssh)" : ""}</option>)}
                </select></label>
              <label className="field"><span>Key passphrase</span>
                <input className="input" type="password" autoComplete="off" value={passphrase} placeholder="if the key has one" onChange={(e) => setPassphrase(e.target.value)} /></label>
            </>
          )}
        </div>
        <div className="row wrap"><span className="dim" style={{ width: 110 }}>Sign in with</span>
          <Segmented value={auth} onChange={setAuth} items={[{ value: "password", label: "Password" }, { value: "key", label: "SSH key" }, { value: "agent", label: "SSH agent" }]} /></div>
        {auth === "password" && (
          <div className="row wrap" style={{ gap: 12 }}>
            <label className="check" title="Stored for your Windows account on this PC only, shared with Connect > SSH. The app never shows it again.">
              <input type="checkbox" checked={savePw} onChange={(e) => setSavePw(e.target.checked)} />Save password (Windows Credential Manager)</label>
            {savedOne && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>A password is saved for {savedOne.user ? savedOne.user + "@" : ""}{savedOne.host}.</span>}
          </div>
        )}
        <Collapsible title="Advanced options" variant="inline" storeKey="nt-sftp-adv">
          <div className="formgrid" style={{ marginTop: 8 }}>
            <label className="field"><span>Protocol</span>
              <select className="input" value={protocol} onChange={(e) => setProtocol(e.target.value)}>
                <option value="auto">Automatic (SFTP, or SCP when the device has no SFTP)</option>
                <option value="sftp">SFTP only</option>
                <option value="scp">SCP only (switches and routers)</option>
              </select></label>
            <label className="field"><span>Encryption</span>
              <select className="input" value={encryption} onChange={(e) => setEncryption(e.target.value)}>
                {Object.entries(presets).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
              </select></label>
          </div>
        </Collapsible>
        {trust && (
          <div className={`banner ${trust.changed ? "bad" : "accent"}`}>
            <span className="grow">
              {trust.changed ? <b>Warning: this device's host key has changed. </b> : <b>First connection to {trust.host}. </b>}
              Its {trust.key_type} key fingerprint is <span className="mono">{trust.fingerprint}</span>.
              {trust.changed ? " That can mean the device was reset, or that someone is intercepting the connection." : " Trust it to continue."}
            </span>
            {!trust.changed && <Btn kind="primary" sm onClick={() => connect(undefined, trust.fingerprint)}>Trust and connect</Btn>}
            <Btn kind="ghost" sm onClick={() => setTrust(null)}>Cancel</Btn>
          </div>
        )}
        <div className="row wrap">
          <Btn type="submit" kind="primary" icon="connect" disabled={busy}>{busy ? "Connecting…" : "Connect"}</Btn>
          <Btn kind="ghost" icon="x" onClick={clear} title="Reset every field">Clear</Btn>
        </div>
      </form>
    </section>
  );
}

// ---- connected ---------------------------------------------------------------------------------------
function Browser({ sess, folder, setFolder, onClose }: { sess: Sess; folder: string; setFolder: (v: string) => void; onClose: () => void }) {
  const { toast } = useApp();
  const [list, setList] = useState<Listing | null>(null);
  const [pathText, setPathText] = useState(sess.home);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [xfers, setXfers] = useState<Xfer[]>([]);
  const [confirm, setConfirm] = useState<Entry | null>(null);
  const [ask, setAsk] = useState<{ title: string; value: string; ok: string; run: (v: string) => Promise<void> } | null>(null);
  const [drag, setDrag] = useState(false);
  const [scpPath, setScpPath] = useState("");
  const [scpDest, setScpDest] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);
  const err = (e: any) => toast(e.message, "bad");
  const gone = (e: any) => { if (/has closed/.test(e.message)) onClose(); else err(e); };

  const open = useCallback((path: string) => {
    api<Listing>(`/api/sftp/${sess.id}/list?path=${encodeURIComponent(path)}`).then((l) => { setList(l); setPathText(l.path); setPicked(new Set()); }).catch(gone);
  }, [sess.id]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (sess.mode === "sftp") open(sess.home); }, [sess, open]);

  const loadXfers = useCallback(() => api<Xfer[]>(`/api/sftp/${sess.id}/transfers`).then(setXfers).catch(() => {}), [sess.id]);
  const active = xfers.some((x) => x.status === "Waiting" || x.status === "Sending");
  useEffect(() => { loadXfers(); }, [loadXfers]);
  const wasActive = useRef(false);
  useEffect(() => {
    if (!active) {
      if (wasActive.current && list) open(list.path); // show uploads that just landed
      wasActive.current = false;
      return;
    }
    wasActive.current = true;
    const t = setInterval(loadXfers, 700);
    return () => clearInterval(t);
  }, [active, loadXfers]); // eslint-disable-line react-hooks/exhaustive-deps

  const download = async (paths: string[]) => {
    if (!paths.length) return;
    try { await post(`/api/sftp/${sess.id}/download`, { paths, folder }); loadXfers(); setPicked(new Set()); } catch (e: any) { gone(e); }
  };
  const upload = async (files: FileList | File[], dir: string) => {
    for (const f of Array.from(files)) {
      try {
        await api(`/api/sftp/${sess.id}/upload?dir=${encodeURIComponent(dir)}&name=${encodeURIComponent(f.name)}`,
          { method: "POST", body: f, headers: { "Content-Type": "application/octet-stream" } });
      } catch (e: any) { gone(e); }
    }
    loadXfers();
  };
  const mkdir = () => list && setAsk({ title: "New folder", value: "", ok: "Create", run: async (name) => {
    await post(`/api/sftp/${sess.id}/mkdir`, { path: joinPath(list.path, name) }); open(list.path);
  } });
  const rename = (e: Entry) => list && setAsk({ title: `Rename ${e.name}`, value: e.name, ok: "Rename", run: async (name) => {
    if (name !== e.name) { await post(`/api/sftp/${sess.id}/rename`, { path: e.path, new: joinPath(list.path, name) }); open(list.path); }
  } });
  const disconnect = async () => { await del(`/api/sftp/sessions/${sess.id}`).catch(() => {}); onClose(); };
  const onDrop = (e: DragEvent) => { e.preventDefault(); setDrag(false); if (list && e.dataTransfer.files.length) upload(e.dataTransfer.files, list.path); };
  const toggle = (p: string) => setPicked((s) => { const n = new Set(s); if (n.has(p)) n.delete(p); else n.add(p); return n; });
  const entries = list?.entries || [];
  const allPicked = entries.length > 0 && entries.every((e) => picked.has(e.path));

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <section className="card">
        <div className="row wrap" style={{ gap: 12 }}>
          <Tile icon="folder" size={34} tone="accent" />
          <div className="grow" style={{ flex: 1, minWidth: 0 }}><b>{sess.title}</b><div className="muted mono" style={{ fontSize: "var(--fs-caption)" }}>{sess.detail}</div></div>
          <Chip tone={sess.mode === "sftp" ? "ok" : "warn"}>{sess.mode.toUpperCase()}</Chip>
          <Btn icon="x" onClick={disconnect}>Disconnect</Btn>
        </div>
        <div className="formgrid" style={{ marginTop: 16 }}>
          <label className="field"><span>Download to (this PC)</span><FolderInput value={folder} set={setFolder} title="Choose where downloads go" /></label>
        </div>
      </section>

      {sess.mode === "scp" ? (
        <section className="card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div className="banner warn"><span className="grow">This device offers SCP only, so its folders can't be listed. Type the full path of a file to fetch, or where to put an upload (for example <span className="mono">flash:</span> or <span className="mono">/tmp/</span>).</span></div>
          <div className="row wrap" style={{ gap: 8 }}>
            <input className="input mono" style={{ flex: "1 1 280px" }} value={scpPath} placeholder="flash:config.text or /etc/config" onChange={(e) => setScpPath(e.target.value)} />
            <Btn kind="primary" icon="download" disabled={!scpPath.trim()} onClick={() => download([scpPath.trim()])}>Download</Btn>
          </div>
          <div className="row wrap" style={{ gap: 8 }}>
            <input className="input mono" style={{ flex: "1 1 280px" }} value={scpDest} placeholder="flash: or /tmp/" onChange={(e) => setScpDest(e.target.value)} />
            <Btn icon="upload" disabled={!scpDest.trim()} onClick={() => fileInput.current?.click()}>Upload files…</Btn>
          </div>
        </section>
      ) : (
        <section className={`card sftp-list ${drag ? "drop" : ""}`} onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}>
          <div className="row wrap" style={{ gap: 8, marginBottom: 12 }}>
            <Btn sm icon="back" disabled={!list?.parent} title="Up one folder" onClick={() => list?.parent && open(list.parent)}>Up</Btn>
            <form className="grow" style={{ display: "flex", minWidth: 200 }} onSubmit={(e) => { e.preventDefault(); open(pathText.trim() || "/"); }}>
              <input className="input mono" style={{ flex: 1 }} aria-label="Remote folder" value={pathText} onChange={(e) => setPathText(e.target.value)} />
            </form>
            <Btn sm icon="refresh" title="Refresh" onClick={() => list && open(list.path)}>Refresh</Btn>
            <Btn sm icon="plus" onClick={mkdir}>New folder</Btn>
            <Btn sm kind="primary" icon="upload" onClick={() => fileInput.current?.click()}>Upload files…</Btn>
            <Btn sm icon="download" disabled={!picked.size} onClick={() => download([...picked])}>Download{picked.size ? ` (${picked.size})` : ""}</Btn>
          </div>
          <div className="tablebox"><div className="scroll">
            <table className="t sticky">
              <thead><tr>
                <th style={{ width: 28 }}><input type="checkbox" aria-label="Select all" checked={allPicked} onChange={() => setPicked(allPicked ? new Set() : new Set(entries.map((e) => e.path)))} /></th>
                <th>Name</th><th className="num">Size</th><th>Modified</th><th>Permissions</th><th style={{ width: 120 }} />
              </tr></thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.path} className={picked.has(e.path) ? "sel" : ""} onDoubleClick={() => (e.type === "dir" ? open(e.path) : download([e.path]))}>
                    <td><input type="checkbox" aria-label={`Select ${e.name}`} checked={picked.has(e.path)} onChange={() => toggle(e.path)} /></td>
                    <td>
                      <button type="button" className="linkbtn row" style={{ gap: 8, color: "var(--text)" }} onClick={() => (e.type === "dir" ? open(e.path) : toggle(e.path))}
                        title={e.type === "dir" ? "Open folder" : "Select"}>
                        <Icon name={e.type === "dir" ? "folder" : "file"} size={16} />{e.name}{e.link && <span className="muted"> (link)</span>}{e.broken && <Chip sm tone="bad">broken link</Chip>}
                      </button>
                    </td>
                    <td className="num mono">{e.type === "file" ? size(e.size) : ""}</td>
                    <td className="muted">{when(e.modified)}</td>
                    <td className="mono muted">{e.mode}</td>
                    <td className="row" style={{ gap: 2, justifyContent: "flex-end" }}>
                      <button className="iconbtn" style={{ width: 28, height: 28 }} title="Download" aria-label={`Download ${e.name}`} onClick={() => download([e.path])}><Icon name="download" size={16} /></button>
                      <button className="iconbtn" style={{ width: 28, height: 28 }} title="Rename" aria-label={`Rename ${e.name}`} onClick={() => rename(e)}><Icon name="edit" size={16} /></button>
                      <button className="iconbtn" style={{ width: 28, height: 28 }} title="Delete" aria-label={`Delete ${e.name}`} onClick={() => setConfirm(e)}><Icon name="trash" size={16} /></button>
                    </td>
                  </tr>
                ))}
                {list && !entries.length && <tr><td colSpan={6} className="muted" style={{ padding: 16 }}>This folder is empty. Drop files here to upload them.</td></tr>}
              </tbody>
            </table>
          </div></div>
          <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 8 }}>Double-click a folder to open it or a file to download it. Drop files from Windows onto the list to upload them here.</div>
        </section>
      )}
      <input ref={fileInput} type="file" multiple hidden onChange={(e) => { if (e.target.files?.length) upload(e.target.files, sess.mode === "scp" ? scpDest.trim() : list?.path || sess.home); e.target.value = ""; }} />

      {xfers.length > 0 && <Transfers sess={sess} xfers={xfers} reload={loadXfers} />}

      {ask && <NameDialog {...ask} onClose={() => setAsk(null)} />}
      {confirm && (
        <ConfirmDialog title={`Delete ${confirm.name}?`} confirm="Delete" onClose={() => setConfirm(null)}
          onConfirm={async () => { await post(`/api/sftp/${sess.id}/delete`, { path: confirm.path }); if (list) open(list.path); }}>
          <p>This removes <span className="mono">{confirm.path}</span> from {sess.host}. It can't be undone. Folders must be empty first.</p>
        </ConfirmDialog>
      )}
    </div>
  );
}

function Transfers({ sess, xfers, reload }: { sess: Sess; xfers: Xfer[]; reload: () => void }) {
  const { toast } = useApp();
  const counts = useMemo(() => ({ ok: xfers.filter((x) => x.status === "OK").length, bad: xfers.filter((x) => x.status === "Problem").length }), [xfers]);
  return (
    <section className="card">
      <div className="card-head"><h2>Transfers</h2>
        <span className="muted">{counts.ok} done{counts.bad ? ` · ${counts.bad} failed` : ""}</span>
        <span style={{ marginLeft: "auto" }}><Btn sm kind="ghost" icon="x" onClick={() => del(`/api/sftp/${sess.id}/transfers`).then(reload).catch(() => {})}>Clear finished</Btn></span>
      </div>
      {xfers.map((x) => {
        const pct = x.size ? Math.min(100, Math.round((x.done / x.size) * 100)) : null;
        const running = x.status === "Waiting" || x.status === "Sending";
        return (
          <div key={x.id} className="list-row" style={{ alignItems: "flex-start" }}>
            <Icon name={x.direction === "download" ? "download" : "upload"} size={16} />
            <div className="grow" style={{ minWidth: 0 }}>
              <div className="ellipsis mono" style={{ fontSize: "var(--fs-caption)" }} title={x.remote}>{x.remote}</div>
              {running && <div className="bar" style={{ margin: "8px 0" }}><div style={{ width: `${pct ?? 5}%` }} /></div>}
              <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>
                {x.direction === "download" ? "to " : "from "}<span className="mono">{x.local}</span> · {size(x.done)}{x.size ? ` of ${size(x.size)}` : ""}{x.speed ? ` · ${size(x.speed)}/s` : ""}
                {x.error && <span style={{ color: "var(--bad-text)" }}> · {x.error}</span>}
              </div>
            </div>
            <Chip sm tone={x.status === "OK" ? "ok" : x.status === "Problem" ? "bad" : running ? "accent" : "neutral"}>{x.status === "Sending" && pct != null ? `${pct}%` : x.status}</Chip>
            {running && <Btn sm kind="ghost" onClick={() => post(`/api/sftp/${sess.id}/transfers/${x.id}/cancel`, {}).then(reload).catch(() => {})}>Cancel</Btn>}
            {x.status === "OK" && x.direction === "download" && <Btn sm kind="ghost" icon="external"
              onClick={() => post("/api/reveal", { path: x.local }).catch((e) => toast(e.message, "bad"))}>Show in folder</Btn>}
          </div>
        );
      })}
    </section>
  );
}

function NameDialog({ title, value, ok, run, onClose }: { title: string; value: string; ok: string; run: (v: string) => Promise<void>; onClose: () => void }) {
  const [v, setV] = useState(value);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ref = useDialog(onClose, !busy);
  const go = async (e: FormEvent) => {
    e.preventDefault();
    const name = v.trim();
    if (!name || /[\\/]/.test(name)) { setError("Type a name without / or \\"); return; }
    setBusy(true); setError("");
    try { await run(name); onClose(); } catch (x: any) { setError(x.message); } finally { setBusy(false); }
  };
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <form className="modal card" role="dialog" aria-modal="true" aria-labelledby="nd-title" ref={ref as any} tabIndex={-1} style={{ width: "min(420px, 100%)" }} onSubmit={go}>
        <h2 id="nd-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>{title}</h2>
        <input className="input mono" autoFocus value={v} onChange={(e) => setV(e.target.value)} aria-label="Name" />
        {error && <div className="banner bad">{error}</div>}
        <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
          <Btn onClick={onClose} disabled={busy}>Cancel</Btn>
          <Btn type="submit" kind="primary" disabled={busy}>{busy ? "Working…" : ok}</Btn>
        </div>
      </form>
    </div>
  );
}

function joinPath(dir: string, name: string) {
  return name.startsWith("/") ? name : (dir.endsWith("/") ? dir : dir + "/") + name;
}
