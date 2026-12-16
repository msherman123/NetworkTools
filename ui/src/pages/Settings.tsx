import { useEffect, useState } from "react";
import { RestartAdmin } from "../shell";
import { BackupsDialog } from "../manage";
import { api, del, post, put } from "../api";
import { useApp } from "../App";
import { Icon } from "../icons";
import { THEMES } from "../theme";
import { Btn, Chip, PageHead, Segmented, Tabs } from "../ui";
import { ADDON_LABEL } from "./Tools";
import { FirewallBlocksCard } from "../security";

const TABS = [{ id: "general", label: "General", icon: "settings" }, { id: "appearance", label: "Appearance", icon: "palette" },
  { id: "addons", label: "Add-ons", icon: "install" }, { id: "integrations", label: "Integrations", icon: "external" },
  { id: "data", label: "Data and privacy", icon: "lock" }];

export default function Settings({ arg }: { arg?: string }) {
  const { status, go, refreshStatus, toast, appearance, network, layout, favorites, tools, openShortcuts, runTool } = useApp();
  // the installer itself is not a tool that "needs setup"
  const needSetup = tools.filter((t) => !t.ready && t.id !== "install_component");
  const [backups, setBackups] = useState(false);
  const tab = arg === "tools" ? "addons" : TABS.some((t) => t.id === arg) ? arg! : "general"; // "tools" was the old name
  const { prefs, update, active, systemDark } = appearance;
  const [busy, setBusy] = useState("");
  const install = async (item: string) => {
    setBusy(item);
    try { const r = await post("/api/jobs", { tool: "install_component", params: { item } }); go(`jobs/${r.id}`); }
    catch (e: any) { toast(e.message, "bad"); } finally { setBusy(""); }
  };
  const yes = (ok: any, good: string, bad: string) => ok ? <Chip tone="ok" icon="check">{good}</Chip> : <Chip tone="warn">{bad}</Chip>;

  return (
    <div className="page">
      <PageHead title="Settings" sub="How NetworkTools looks and behaves, its add-ons, and the data it keeps."
        tabs={<Tabs label="Settings" reorderKey="settings" value={tab} items={TABS.map((t) => ({ ...t, href: `#/settings/${t.id}` }))} />} />
      {tab === "general" && <div className="grid g2">
        <section className="card">
          <div className="card-head"><h2>Active network</h2></div>
          <p className="dim" style={{ marginTop: 0 }}>Tools and Overview use this network as their default target. You can also change it in the top bar.</p>
          {network.options.length ? (
            <select className="input" value={network.value} onChange={(e) => network.set(e.target.value)} aria-label="Active network">
              {network.options.map((o) => <option key={o.value} value={o.value}>{o.value} · {o.label}</option>)}
            </select>
          ) : <div className="muted">No networks yet.</div>}
          <div style={{ marginTop: 12 }}><a href="#/owned">Manage my networks</a></div>
        </section>
        <section className="card">
          <div className="card-head"><h2>Sidebar</h2></div>
          <p className="dim" style={{ marginTop: 0 }}>Drag sections in the sidebar, or the tabs on any page, to reorder them. Right-click a tab to reset that page&rsquo;s tab order. Star a tool to pin it under Favorites.</p>
          <div className="row wrap" style={{ gap: 8 }}>
            {favorites.ids.length > 0 ? favorites.ids.map((id) => <Chip key={id} icon="star">{tools.find((t) => t.id === id)?.name || id}</Chip>) : <span className="muted">No favorites yet.</span>}
          </div>
          <div className="row wrap" style={{ gap: 8, marginTop: 14 }}>
            <Btn icon="refresh" onClick={() => { layout.reset(); toast("Sidebar order reset"); }}>Reset order</Btn>
            <Btn icon="keyboard" onClick={openShortcuts}>Keyboard shortcuts</Btn>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><h2>Shortcut</h2></div>
          <p className="dim" style={{ marginTop: 0 }}>Put a NetworkTools icon on your desktop so you can start it with a double-click.</p>
          <Btn icon="plus" onClick={async () => { try { const r = await post("/api/setup/shortcut", {}); toast(`Created ${r.path}`); } catch (e: any) { toast(e.message, "bad"); } }}>Create desktop shortcut</Btn>
        </section>
      </div>}
      {tab === "appearance" && <div className="grid g2">
        <section className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-head"><h2>Theme</h2>{prefs.followSystem && <span className="muted" style={{ fontSize: 13 }}>Windows is in {systemDark ? "dark" : "light"} mode</span>}</div>
          {([["Dark", true], ["Light", false]] as const).map(([label, isDark]) => <div key={label}>
          <div className="theme-group" id={`theme-group-${label}`}>{label}</div>
          <div className="themes" role="radiogroup" aria-labelledby={`theme-group-${label}`}>
            {THEMES.filter((t) => t.dark === isDark).map((t) => {
              const on = active === t.id;
              const w = t.sw;
              return (
                <button key={t.id} type="button" role="radio" aria-checked={on} className={`theme-card ${on ? "on" : ""}`}
                  onClick={() => update(prefs.followSystem ? (t.dark ? { darkTheme: t.id } : { lightTheme: t.id }) : { theme: t.id })}>
                  <span className="theme-prev" aria-hidden="true" style={{ background: w.bg, borderColor: w.border }}>
                    <span style={{ width: "30%", background: w.panel, borderRight: `1px solid ${w.border}`, padding: "10px 8px", display: "flex", flexDirection: "column", gap: 6 }}>
                      <i style={{ width: "70%", background: w.accent }} /><i style={{ width: "85%", background: w.surface2 }} /><i style={{ width: "60%", background: w.surface2 }} />
                    </span>
                    <span style={{ flex: 1, padding: 10, display: "flex", flexDirection: "column", gap: 8 }}>
                      <i style={{ width: "50%", height: 8, background: w.text, opacity: 0.85 }} />
                      <span style={{ flex: 1, borderRadius: 6, background: w.surface, border: `1px solid ${w.border}` }} />
                      <i style={{ width: "40%", height: 14, borderRadius: 4, background: w.btn }} />
                    </span>
                  </span>
                  <span className="row" style={{ gap: 8 }}>
                    <span style={{ minWidth: 0 }}><b style={{ display: "block" }}>{t.name}</b><small className="muted">{t.sub}</small></span>
                    {on && <span style={{ marginLeft: "auto", color: "var(--accent)" }}><Icon name="check" size={18} /></span>}
                  </span>
                </button>
              );
            })}
          </div>
          </div>)}
          <div className="setting-row">
            <label className="check" style={{ alignItems: "flex-start" }}>
              <input type="checkbox" checked={prefs.followSystem} onChange={(e) => update({ followSystem: e.target.checked })} style={{ marginTop: 3 }} />
              <span><b>Follow Windows light and dark mode</b><br /><small className="muted">Switches with Windows. Pick which dark and light theme it uses below.</small></span>
            </label>
          </div>
          {prefs.followSystem && (
            <div className="setting-row row wrap" style={{ gap: 24 }}>
              <label className="field" style={{ minWidth: 200 }}><span>When Windows is dark</span>
                <select className="input" value={prefs.darkTheme} onChange={(e) => update({ darkTheme: e.target.value })}>
                  {THEMES.filter((t) => t.dark).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
              <label className="field" style={{ minWidth: 200 }}><span>When Windows is light</span>
                <select className="input" value={prefs.lightTheme} onChange={(e) => update({ lightTheme: e.target.value })}>
                  {THEMES.filter((t) => !t.dark).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></label>
            </div>
          )}
          <div className="setting-row row wrap" style={{ gap: 16 }}>
            <span><b>Density</b><br /><small className="muted">Compact fits more rows in tables and lists</small></span>
            <span style={{ marginLeft: "auto" }}><Segmented value={prefs.density} onChange={(v) => update({ density: v as any })}
              items={[{ value: "comfortable", label: "Comfortable" }, { value: "compact", label: "Compact" }]} /></span>
          </div>
        </section>
      </div>}
      {tab === "addons" && <div className="grid g2">
        <section className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-head"><h2>This PC and add-ons</h2><span className="row" style={{ gap: 8 }}>
            <Btn sm icon="refresh" onClick={() => { refreshStatus(); toast("Checked again"); }} title="Check again for installed add-ons">Check again</Btn>
            <Btn sm icon="install" onClick={() => go("tools/install_component")}>Install add-ons</Btn></span></div>
          {!status ? <div className="muted">Connecting…</div> : (
            <dl className="kv" style={{ gridTemplateColumns: "140px minmax(0,1fr)" }}>
              <dt>Version</dt><dd>{status.version}</dd>
              <dt>System</dt><dd>{status.platform}</dd>
              <dt>Privileges</dt><dd><span className="row">{yes(status.admin, "Administrator", "Standard user")}{!status.admin && /windows/i.test(status.platform || "") && <RestartAdmin />}</span></dd>
              <dt>Nmap</dt><dd>{status.nmap ? <span className="mono" style={{ fontSize: 12 }}>{status.nmap}</span> : <span className="row"><Chip tone="warn">Not installed</Chip>{status.winget && <Btn sm icon="install" disabled={busy === "nmap"} onClick={() => install("nmap")}>Install Nmap</Btn>}</span>}</dd>
              <dt>Npcap</dt><dd>{status.npcap === null ? "—" : status.npcap ? <Chip tone="ok" icon="check">Installed</Chip> : <span className="row"><Chip tone="warn">Not installed</Chip>{status.winget && <Btn sm icon="install" disabled={busy === "npcap"} onClick={() => install("npcap")}>Install Npcap</Btn>}</span>}</dd>
              <dt>Vendor lists</dt><dd>{status.oui && status.bt_names ? <Chip tone="ok" icon="check">Downloaded</Chip> : <Btn sm icon="install" onClick={async () => { const r = await post("/api/jobs", { tool: "mac_vendor", params: { update: true } }); go(`jobs/${r.id}`); }}>Download now</Btn>}</dd>
              <dt>Interfaces</dt><dd>{(status.interfaces || []).map((i: any) => <div key={i.name + i.ip}>{i.name} <span className="mono muted">{i.ip}{i.subnet ? ` (${i.subnet})` : ""}</span></div>)}</dd>
            </dl>
          )}
        </section>
        <section className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-head"><h2>Tools needing setup</h2></div>
          {needSetup.length === 0 ? <div className="muted">Every tool is ready.</div> :
            needSetup.map((t) => (
              <div key={t.id} className="list-row"><Icon name={t.icon} size={16} /><span className="grow"><b>{t.name}</b><br /><small className="muted">{t.status}</small></span>
                {t.addon && <Btn sm kind="primary" icon="download" onClick={() => runTool("install_component", { item: t.addon }, true)}>Install {ADDON_LABEL[t.addon] || t.addon}</Btn>}
                <Btn sm onClick={() => go(`tools/${t.id}`)}>Open</Btn></div>))}
        </section>
      </div>}
      {tab === "integrations" && <Integrations toast={toast} />}
      {tab === "data" && <div className="grid g2">
        <section className="card">
          <div className="card-head"><h2>Where data is kept</h2></div>
          <p className="dim" style={{ marginTop: 0 }}>Everything stays on this PC: devices, run history, captures and alerts are in the data folder.</p>
          <div className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{status?.data_dir || "—"}</div>
        </section>
        <section className="card">
          <div className="card-head"><h2>Backups and undo</h2></div>
          <p className="dim" style={{ marginTop: 0 }}>Every startup entry, service, task or program entry removed from NetworkTools is backed up first. Restore puts it back.</p>
          <div><Btn icon="history" onClick={() => setBackups(true)}>Open backups</Btn></div>
        </section>
        <FirewallBlocksCard />
        <section className="card">
          <div className="card-head"><h2>Online lookups</h2></div>
          <ul className="dim" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.7 }}>
            <li>Owner lookups (Traceroute, Host dossier, DNS leak test, Connections) ask Team Cymru's public DNS service, for public addresses only.</li>
            <li>CVE checks in the Host dossier ask the NIST NVD service, only when you tick that option.</li>
            <li>The DNS tools query the public resolvers they list.</li>
          </ul>
        </section>
        <section className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-head"><h2>Clear data</h2></div>
          <div className="setting-row row wrap" style={{ gap: 16 }}>
            <span className="grow"><b>Run history</b><br /><small className="muted">Every tool run, its commands and results</small></span>
            <Btn icon="trash" onClick={async () => { const r = await del("/api/jobs"); toast(`Removed ${r.removed} runs`); }}>Clear run history</Btn>
          </div>
          <div className="setting-row row wrap" style={{ gap: 16 }}>
            <span className="grow"><b>Alerts</b><br /><small className="muted">Monitor and Network watch alerts</small></span>
            <Btn icon="trash" onClick={async () => { await del("/api/alerts"); toast("Alerts cleared"); }}>Clear alerts</Btn>
          </div>
          <div className="setting-row row wrap" style={{ gap: 16 }}>
            <span className="grow"><b>Saved tool settings</b><br /><small className="muted">The last values you entered in each tool, kept in this browser</small></span>
            <Btn icon="trash" onClick={() => { Object.keys(localStorage).filter((k) => k.startsWith("nt-params-")).forEach((k) => localStorage.removeItem(k)); toast("Saved tool settings cleared"); }}>Clear saved settings</Btn>
          </div>
        </section>
      </div>}
      {backups && <BackupsDialog onClose={() => setBackups(false)} />}
    </div>
  );
}

type KeyInfo = { name: string; label: string; help: string; set: boolean };

function Integrations({ toast }: { toast: (m: string, t?: "ok" | "bad") => void }) {
  const [keys, setKeys] = useState<KeyInfo[]>([]);
  const [values, setValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");
  const [tested, setTested] = useState<Record<string, { ok: boolean; message: string }>>({});
  const load = () => api<{ keys: KeyInfo[] }>("/api/settings/keys").then((r) => setKeys(r.keys)).catch(() => {});
  useEffect(() => { load(); }, []);
  const dirty = keys.filter((k) => (values[k.name] ?? "") !== "");
  const saveAll = async () => {
    setBusy("save");
    try {
      for (const k of dirty) await put("/api/settings/keys", { name: k.name, value: values[k.name] });
      setValues({}); setTested({}); await load();
      toast(dirty.length === 1 ? "Key saved" : `${dirty.length} keys saved`);
    } catch (e: any) { toast(e.message, "bad"); } finally { setBusy(""); }
  };
  const remove = async (k: KeyInfo) => {
    setBusy(k.name);
    try { await put("/api/settings/keys", { name: k.name, value: "" }); setTested((t) => ({ ...t, [k.name]: undefined as any })); await load(); toast(`${k.label} key removed`); }
    catch (e: any) { toast(e.message, "bad"); } finally { setBusy(""); }
  };
  const test = async (k: KeyInfo) => {
    setBusy(`t-${k.name}`);
    try { const r = await post<{ ok: boolean; message: string }>(`/api/settings/keys/${k.name}/test`, {}); setTested((t) => ({ ...t, [k.name]: r })); }
    catch (e: any) { setTested((t) => ({ ...t, [k.name]: { ok: false, message: e.message } })); } finally { setBusy(""); }
  };
  const statusOf = (k: KeyInfo) => {
    const t = tested[k.name];
    if (t) return <Chip sm tone={t.ok ? "ok" : "bad"} icon={t.ok ? "check" : "x"} title={t.message}>{t.ok ? "Works" : "Refused"}</Chip>;
    return k.set ? <Chip sm tone="accent">Saved</Chip> : <Chip sm>Not set</Chip>;
  };
  return (
    <div className="grid g2">
      <section className="card" style={{ gridColumn: "1 / -1" }}>
        <div className="card-head"><h2>Reputation and exposure keys</h2>
          <Btn sm kind={dirty.length ? "primary" : "secondary"} disabled={!dirty.length || busy === "save"} onClick={saveAll}>
            {busy === "save" ? "Saving…" : dirty.length > 1 ? `Save ${dirty.length} keys` : "Save"}</Btn></div>
        <p className="dim" style={{ marginTop: 0 }}>Keys stay on this PC and are only sent to the service they belong to. Paste a key, press Save, then Test it.</p>
        <div className="keytable" role="table" aria-label="API keys">
          <div className="keyrow head" role="row"><span role="columnheader">Service</span><span role="columnheader">Status</span><span role="columnheader">Key</span><span role="columnheader" /></div>
          {keys.map((k) => (
            <div key={k.name} className="keyrow" role="row">
              <span role="cell" className="stack"><b>{k.label}</b><small className="muted">{k.help}</small></span>
              <span role="cell">{statusOf(k)}</span>
              <span role="cell"><input className="input mono" type="password" autoComplete="off" aria-label={`${k.label} key`}
                placeholder={k.set ? "•••••••• saved; type to replace" : "Paste key"}
                value={values[k.name] ?? ""} onChange={(e) => setValues((v) => ({ ...v, [k.name]: e.target.value }))} /></span>
              <span role="cell" className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
                {k.set && <Btn sm disabled={busy === `t-${k.name}`} onClick={() => test(k)}>{busy === `t-${k.name}` ? "Testing…" : "Test"}</Btn>}
                {k.set && <Btn sm icon="trash" disabled={busy === k.name} onClick={() => remove(k)} title={`Remove the ${k.label} key`}>Remove</Btn>}
              </span>
            </div>
          ))}
        </div>
      </section>
      <section className="card" style={{ gridColumn: "1 / -1" }}>
        <div className="card-head"><h2>Always on, no key needed</h2></div>
        <div className="row wrap" style={{ gap: 8 }}>
          {["DNS blocklists", "Shodan InternetDB", "GreyNoise Community", "Certificate transparency (crt.sh)", "Passive DNS", "Team Cymru owner lookups"].map((n) =>
            <Chip key={n} tone="ok" icon="check">{n}</Chip>)}
        </div>
        <p className="dim" style={{ marginBottom: 0 }}>The Host dossier uses these for public addresses only. Private addresses never leave this PC.</p>
      </section>
      <SnmpProfiles />
    </div>
  );
}

/** Saved SNMP credentials (made with "Save these credentials as" in SNMP walk). Secrets are never sent to the UI. */
function SnmpProfiles() {
  const { toast, go } = useApp();
  const [d, setD] = useState<{ profiles: any[]; encrypted: boolean } | null>(null);
  const load = () => api("/api/snmp/profiles").then(setD).catch(() => {});
  useEffect(() => { load(); }, []);
  const remove = async (name: string) => {
    try { await del(`/api/snmp/profiles/${encodeURIComponent(name)}`); toast(`Removed ${name}`); load(); } catch (e: any) { toast(e.message, "bad"); }
  };
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head"><h2>Saved SNMP credentials</h2>
        <span className="muted" style={{ fontSize: 13 }}>{d?.encrypted ? "Encrypted for your Windows account" : "Stored on this PC"}</span></div>
      {!d || d.profiles.length === 0 ? (
        <div className="dim">None yet. In <button className="linkbtn" onClick={() => go("tools/snmp_walk")}>SNMP walk</button>, fill in a community or v3 user and use "Save these credentials as".</div>
      ) : (
        <div className="col" style={{ gap: 8 }}>
          {d.profiles.map((p) => (
            <div key={p.name} className="row" style={{ gap: 10 }}>
              <b style={{ flex: 1 }}>{p.name}</b>
              <Chip sm>{p.version}</Chip>
              {p.user && <span className="mono muted" style={{ fontSize: 12.5 }}>{p.user}</span>}
              <Btn sm icon="trash" onClick={() => remove(p.name)}>Remove</Btn>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
