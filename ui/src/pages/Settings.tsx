import { useEffect, useState } from "react";
import { RestartAdmin } from "../shell";
import { BackupsDialog } from "../manage";
import { api, del, post, put } from "../api";
import { useApp } from "../App";
import { RunButton, startJob, useRunning } from "../jobs";
import { Icon } from "../icons";
import { THEMES } from "../theme";
import { ctxMenu } from "../menu";
import { Btn, Chip, ErrorBoundary, PageHead, Segmented } from "../ui";
import { SettingGroup, SettingRow, ThemeCards, Toggle } from "../settingsui";
import { openWelcome } from "../welcome";
import { ADDON_LABEL } from "./Tools";
import { FirewallBlocksCard } from "../security";
import { ProgramsCard } from "../programs";
import { InstalledCard } from "../installed";
import { NetworksSettings } from "./Owned";

const CATS = [
  { id: "general", label: "General", icon: "settings", sub: "Start-up, the sidebar and shortcuts" },
  { id: "appearance", label: "Appearance", icon: "palette", sub: "Theme, Windows light and dark mode, and density" },
  { id: "networks", label: "Networks", icon: "subnet", sub: "The active network, saved networks and known devices" },
  { id: "addons", label: "Add-ons", icon: "install", sub: "Programs the tools use, and which tools still need one" },
  { id: "integrations", label: "Integrations", icon: "external", sub: "Keys for reputation and exposure services, saved SNMP credentials" },
  { id: "data", label: "Data and privacy", icon: "lock", sub: "What is kept on this PC, what is looked up online, and how to clear it" },
  { id: "about", label: "About", icon: "info", sub: "Version, system and network interfaces" },
];
const OLD_NAMES: Record<string, string> = { tools: "addons", owned: "networks" };

/** Every setting by name, so "Find a setting" can jump to the right page. */
const INDEX: [string, string, string][] = [
  ["general", "Show the welcome again", "first run tour setup"], ["general", "Optional setup on Overview", "finish setup strip hide"],
  ["general", "Favorite tools", "star pin"], ["general", "Sidebar order", "reset reorder sections tabs"], ["general", "Keyboard shortcuts", "keys hotkeys"],
  ["general", "Desktop shortcut", "icon start"], ["appearance", "Theme", "dark light colour color midnight slate daylight frost system windows"],
  ["appearance", "Follow Windows light and dark mode", "system auto"], ["appearance", "Density", "compact comfortable rows"],
  ["appearance", "Sidebar as icons", "rail collapse narrow"], ["networks", "Active network", "default target subnet"],
  ["networks", "Saved networks", "subnet wifi ssid my networks add"], ["networks", "Known devices", "mine owned label"],
  ["addons", "Administrator rights", "admin privileges elevated restart"], ["addons", "winget", "package manager app installer"],
  ["addons", "Vendor lists", "oui mac maker bluetooth names download"], ["addons", "Tools needing setup", "finish setup install"],
  ["addons", "Installed add-ons", "uninstall nmap npcap wireshark wsl"], ["addons", "Required programs", "path locate"],
  ["integrations", "API keys", "shodan virustotal abuseipdb greynoise reputation"], ["integrations", "Saved SNMP credentials", "community v3"],
  ["data", "Data folder", "where stored database location"], ["data", "Backups and undo", "restore removed startup"],
  ["data", "Firewall blocks", "rules unblock"], ["data", "Online lookups", "privacy cymru nvd internet"],
  ["data", "Clear run history", "delete jobs"], ["data", "Clear alerts", "delete"], ["data", "Clear saved tool settings", "params reset"],
  ["about", "Version", "update release"], ["about", "Network interfaces", "adapters ip"],
];
const SETUP_IDS = ["discover", "oui", "nmap"]; // the steps of Overview's optional setup strip

export default function Settings({ arg }: { arg?: string }) {
  const [q, setQ] = useState("");
  const raw = OLD_NAMES[arg || ""] || arg || "";
  const cat = CATS.find((c) => c.id === raw) || CATS[0];
  const ql = q.trim().toLowerCase();
  const hits = ql ? INDEX.filter(([, t, k]) => `${t} ${k}`.toLowerCase().includes(ql)) : [];
  const navMenu = (id: string, label: string) => ctxMenu(() => ({ label: `${label} options`, head: label, items: [
    { icon: "arrow", label: "Open", onClick: () => { location.hash = `#/settings/${id}`; } },
    { icon: "external", label: "Open in new window", onClick: () => { window.open(`#/settings/${id}`, "_blank", "noopener"); } },
    { icon: "copy", label: "Copy link", onClick: () => navigator.clipboard?.writeText(`${location.origin}${location.pathname}#/settings/${id}`) },
  ] }));

  return (
    <div className="page">
      <PageHead title="Settings" sub="How NetworkTools looks and behaves, its add-ons, and the data it keeps." />
      <div className="settings">
        <nav className="settings-nav" aria-label="Settings categories">
          <label className="filter settings-find"><Icon name="search" size={16} />
            <input type="search" placeholder="Find a setting" aria-label="Find a setting" value={q} onChange={(e) => setQ(e.target.value)} /></label>
          {CATS.map((c) => (
            <a key={c.id} href={`#/settings/${c.id}`} className={!ql && cat.id === c.id ? "active" : ""} aria-current={!ql && cat.id === c.id ? "page" : undefined}
              onClick={() => setQ("")} {...navMenu(c.id, c.label)}>
              <Icon name={c.icon} size={16} /><span>{c.label}</span>
            </a>
          ))}
        </nav>
        <div className="settings-body">
          {ql ? <>
            <h2 className="settings-title">Results for “{q.trim()}”</h2>
            <SettingGroup>
              {hits.length === 0 ? <SettingRow icon="search" title="No setting matches" desc="Try another word, such as theme, admin or key." /> :
                hits.map(([c, t]) => { const cc = CATS.find((x) => x.id === c)!; return (
                  <SettingRow key={c + t} icon={cc.icon} title={t} desc={cc.label}
                    control={<Btn sm icon="arrow" onClick={() => { setQ(""); location.hash = `#/settings/${c}`; }}>Go</Btn>} />); })}
            </SettingGroup>
          </> : <>
            <h2 className="settings-title">{cat.label}</h2>
            <p className="settings-sub">{cat.sub}</p>
            <ErrorBoundary key={cat.id} label={cat.label}>
              {cat.id === "general" && <General />}
              {cat.id === "appearance" && <Appearance />}
              {cat.id === "networks" && <NetworksSettings />}
              {cat.id === "addons" && <Addons />}
              {cat.id === "integrations" && <Integrations />}
              {cat.id === "data" && <DataPrivacy />}
              {cat.id === "about" && <About />}
            </ErrorBoundary>
          </>}
        </div>
      </div>
    </div>
  );
}

function General() {
  const { layout, favorites, tools, openShortcuts, toast } = useApp();
  const [skipped, setSkipped] = useState<string[]>(() => { try { return JSON.parse(localStorage.getItem("nt-setup-skip") || "[]"); } catch { return []; } });
  const setupOn = SETUP_IDS.some((id) => !skipped.includes(id));
  const setSetup = (on: boolean) => { const v = on ? [] : SETUP_IDS; setSkipped(v); localStorage.setItem("nt-setup-skip", JSON.stringify(v)); };
  const favs = favorites.ids.map((id) => tools.find((t) => t.id === id)).filter(Boolean) as any[];
  return <>
    <SettingGroup title="Getting started">
      <SettingRow icon="help" title="Show the welcome again" desc="Theme, home network and vendor lists in three short steps"
        control={<Btn sm onClick={openWelcome}>Open</Btn>} />
      <SettingRow icon="check" title="Optional setup on Overview" desc="The strip of suggested next steps at the bottom of Overview. Hidden steps come back when this is turned on."
        control={<Toggle on={setupOn} onChange={setSetup} label="Optional setup on Overview" />} />
    </SettingGroup>
    <SettingGroup title="Sidebar">
      <SettingRow icon="star" title="Favorite tools" desc={favs.length ? `${favs.length} pinned under Favorites. Star a tool to add it.` : "Star a tool to pin it under Favorites."}>
        {favs.length === 0 ? <span className="muted">No favorites yet.</span> : favs.map((t) => (
          <div key={t.id} className="list-row"><Icon name={t.icon} size={16} /><span className="grow">{t.name}</span>
            <Btn sm kind="ghost" icon="x" onClick={() => favorites.toggle(t.id)}>Remove</Btn></div>))}
      </SettingRow>
      <SettingRow icon="sort" title="Section and tab order" desc="Drag sections in the sidebar, or tabs on any page, to reorder them. This puts everything back."
        control={<Btn sm icon="refresh" onClick={() => { layout.reset(); toast("Sidebar order reset"); }}>Reset order</Btn>} />
    </SettingGroup>
    <SettingGroup title="Shortcuts">
      <SettingRow icon="keyboard" title="Keyboard shortcuts" desc="Ctrl K to search, Ctrl B to fold the sidebar, G then a letter to jump"
        control={<Btn sm onClick={openShortcuts}>View all</Btn>} />
      <SettingRow icon="monitor" title="Desktop shortcut" desc="Put a NetworkTools icon on the desktop to start it with a double-click"
        control={<Btn sm icon="plus" onClick={async () => { try { const r = await post("/api/setup/shortcut", {}); toast(`Created ${r.path}`); } catch (e: any) { toast(e.message, "bad"); } }}>Create</Btn>} />
    </SettingGroup>
  </>;
}

function Appearance() {
  const { appearance, rail, setRail } = useApp();
  const { prefs, update, active, systemDark } = appearance;
  const activeDark = THEMES.find((t) => t.id === active)?.dark !== false;
  const pick = (dark: boolean) => (id: string) => update(prefs.followSystem ? (dark ? { darkTheme: id } : { lightTheme: id }) : { theme: id });
  const name = (id: string) => THEMES.find((t) => t.id === id)?.name || id;
  return <>
    <SettingGroup title="Theme">
      <SettingRow icon="theme" title="Follow Windows light and dark mode" desc={prefs.followSystem ? `Windows is in ${systemDark ? "dark" : "light"} mode, so ${name(active)} is in use` : "Switch themes when Windows switches"}
        control={<Toggle on={prefs.followSystem} onChange={(v) => update({ followSystem: v })} label="Follow Windows light and dark mode" />} />
      <SettingRow icon="moon" title="Dark themes" desc={prefs.followSystem ? `Used when Windows is dark: ${name(prefs.darkTheme)}` : activeDark ? `In use: ${name(active)}` : "Three dark themes"}
        defaultOpen={activeDark}>
        <ThemeCards dark active={prefs.followSystem ? prefs.darkTheme : active} onPick={pick(true)} />
      </SettingRow>
      <SettingRow icon="sun" title="Light themes" desc={prefs.followSystem ? `Used when Windows is light: ${name(prefs.lightTheme)}` : !activeDark ? `In use: ${name(active)}` : "Three light themes"}
        defaultOpen={!activeDark}>
        <ThemeCards dark={false} active={prefs.followSystem ? prefs.lightTheme : active} onPick={pick(false)} />
      </SettingRow>
    </SettingGroup>
    <SettingGroup title="Layout">
      <SettingRow icon="columns" title="Density" desc="Compact fits more rows in tables and lists"
        control={<Segmented value={prefs.density} onChange={(v) => update({ density: v as any })}
          items={[{ value: "comfortable", label: "Comfortable" }, { value: "compact", label: "Compact" }]} />} />
      <SettingRow icon="overview" title="Sidebar as icons" desc="Fold the sidebar to a narrow icon rail (Ctrl B). Windows under 1100 px wide always use the rail."
        control={<Toggle on={rail} onChange={setRail} label="Sidebar as icons" />} />
    </SettingGroup>
  </>;
}

function Addons() {
  const { status, refreshStatus, toast, go, tools, runTool } = useApp();
  const needSetup = tools.filter((t) => !t.ready && t.id !== "install_component");
  const vendorRun = useRunning("mac_vendor", (p) => !!p.update);
  return <>
    <SettingGroup title="This PC">
      <SettingRow icon="lock" title="Administrator rights" desc="Needed for some process details, Nmap SYN scans and packet capture"
        control={!status ? <span className="muted">Checking…</span> : status.admin ? <Chip tone="ok" icon="check">Administrator</Chip>
          : <span className="row" style={{ gap: 8 }}><Chip tone="warn">Standard user</Chip>{/windows/i.test(status.platform || "") && <RestartAdmin />}</span>} />
      <SettingRow icon="install" title="Package manager (winget)" desc="Installs add-ons without a browser"
        control={status?.winget ? <Chip tone="ok" icon="check">Available</Chip> : status?.winget === false
          ? <a className="btn sm" href="https://apps.microsoft.com/detail/9nblggh4nns1" target="_blank" rel="noreferrer" title="App Installer from Microsoft Store includes winget"><Icon name="external" size={16} />Get App Installer</a>
          : <span className="muted">—</span>} />
      <SettingRow icon="tag" title="Vendor lists" desc="Name the maker of each device from its MAC address or Bluetooth ID"
        control={status?.oui && status?.bt_names && !vendorRun ? <Chip tone="ok" icon="check">Downloaded</Chip>
          : <RunButton sm kind="secondary" icon="download" label="Download" busy="Downloading" name="Vendor list download" live={vendorRun}
              run={() => startJob("mac_vendor", { update: true }).catch((e: any) => toast(e.message, "bad"))} />} />
      <SettingRow icon="refresh" title="Look for add-ons again" desc="After installing something outside NetworkTools"
        control={<Btn sm icon="refresh" onClick={() => { refreshStatus(); toast("Checked again"); }}>Check again</Btn>} />
    </SettingGroup>
    <SettingGroup title={needSetup.length ? `Tools needing setup (${needSetup.length})` : "Tools needing setup"}>
      {needSetup.length === 0 ? <SettingRow icon="check" title="Every tool is ready" /> : needSetup.map((t) => (
        <SettingRow key={t.id} icon={t.icon} title={t.name} desc={t.status}
          onContextMenu={ctxMenu(() => ({ label: `${t.name} options`, head: t.name, items: [
            { icon: "arrow", label: "Open tool", onClick: () => go(`tools/${t.id}`) },
            ...(t.addon && !t.needs?.some((n) => n.required) ? [{ icon: "download", label: `Install ${ADDON_LABEL[t.addon] || t.addon}`, onClick: () => runTool("install_component", { item: t.addon }, true) }] : []),
          ] })).onContextMenu}
          control={<span className="row" style={{ gap: 8 }}>
            {!t.needs?.some((n) => n.required) && t.addon && <Btn sm kind="primary" icon="download" onClick={() => runTool("install_component", { item: t.addon }, true)}>Install {ADDON_LABEL[t.addon] || t.addon}</Btn>}
            <Btn sm onClick={() => go(`tools/${t.id}`)}>Open</Btn></span>} />))}
      <SettingRow icon="install" title="Install add-ons" desc="Nmap, Npcap, Wireshark, WSL and the rest, from one place"
        control={<Btn sm onClick={() => go("tools/install_component")}>Open installer</Btn>} />
    </SettingGroup>
    <SettingGroup title="Installed and required programs">
      <InstalledCard />
      <ProgramsCard />
    </SettingGroup>
  </>;
}

function DataPrivacy() {
  const { status, toast } = useApp();
  const [backups, setBackups] = useState(false);
  const dir = status?.data_dir || "";
  return <>
    <SettingGroup title="On this PC">
      <SettingRow icon="folder" title="Data folder" desc={<span className="mono" style={{ wordBreak: "break-all" }}>{dir || "—"}</span>}
        onContextMenu={dir ? ctxMenu(() => ({ label: "Data folder", items: [{ icon: "copy", label: "Copy path", onClick: () => navigator.clipboard?.writeText(dir) }] })).onContextMenu : undefined}
        control={dir ? <Btn sm icon="copy" onClick={() => { navigator.clipboard?.writeText(dir); toast("Path copied"); }}>Copy path</Btn> : undefined} />
      <SettingRow icon="history" title="Backups and undo" desc="Startup entries, services, tasks and programs removed here are backed up first"
        control={<Btn sm onClick={() => setBackups(true)}>Open backups</Btn>} />
    </SettingGroup>
    <SettingGroup title="Firewall">
      <FirewallBlocksCard />
    </SettingGroup>
    <SettingGroup title="Online lookups">
      <SettingRow icon="globe" title="What leaves this PC" desc="Only public addresses are looked up. Private addresses never leave this PC.">
        <ul className="dim" style={{ margin: 0, paddingLeft: 20, lineHeight: 1.7 }}>
          <li>Owner lookups (Traceroute, Host dossier, DNS leak test, Connections) ask Team Cymru's public DNS service.</li>
          <li>CVE checks in the Host dossier ask the NIST NVD service, only when you tick that option.</li>
          <li>The DNS tools query the public resolvers they list.</li>
        </ul>
      </SettingRow>
    </SettingGroup>
    <SettingGroup title="Clear data">
      <SettingRow icon="jobs" title="Run history" desc="Every tool run, its commands and results"
        control={<Btn sm icon="trash" onClick={async () => { const r = await del("/api/jobs"); toast(`Removed ${r.removed} runs`); }}>Clear</Btn>} />
      <SettingRow icon="bell" title="Alerts" desc="Monitor and Network watch alerts"
        control={<Btn sm icon="trash" onClick={async () => { await del("/api/alerts"); toast("Alerts cleared"); }}>Clear</Btn>} />
      <SettingRow icon="edit" title="Saved tool settings" desc="The last values you entered in each tool, kept in this browser"
        control={<Btn sm icon="trash" onClick={() => { Object.keys(localStorage).filter((k) => k.startsWith("nt-params-")).forEach((k) => localStorage.removeItem(k)); toast("Saved tool settings cleared"); }}>Clear</Btn>} />
    </SettingGroup>
    {backups && <BackupsDialog onClose={() => setBackups(false)} />}
  </>;
}

function About() {
  const { status, toast } = useApp();
  const ifs: any[] = status?.interfaces || [];
  const copy = (v: string) => { navigator.clipboard?.writeText(v); toast("Copied"); };
  return <>
    <SettingGroup title="NetworkTools">
      <SettingRow icon="brand" title="Version" desc="Local engine and interface, served from this PC" control={<span className="mono">{status?.version || "—"}</span>} />
      <SettingRow icon="monitor" title="System" desc={status?.platform || "—"} />
    </SettingGroup>
    <SettingGroup title={`Network interfaces (${ifs.length})`}>
      {ifs.map((i) => (
        <SettingRow key={i.name + i.ip} icon={/wi-?fi|wlan|wireless/i.test(i.name) ? "wifi" : "lan"} title={i.name}
          desc={<span className="mono">{i.ip}{i.subnet ? ` · ${i.subnet}` : ""}</span>}
          onContextMenu={ctxMenu(() => ({ label: `${i.name} options`, head: i.name, items: [
            { icon: "copy", label: "Copy address", onClick: () => copy(i.ip) },
            ...(i.subnet ? [{ icon: "copy", label: "Copy subnet", onClick: () => copy(i.subnet) }] : []),
          ] })).onContextMenu} />))}
    </SettingGroup>
  </>;
}

type KeyInfo = { name: string; label: string; help: string; set: boolean };

function Integrations() {
  const { toast } = useApp();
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
    <>
      <SettingGroup title="Reputation and exposure keys">
      <section className="card">
        <div className="card-head"><h2>API keys</h2>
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
              <span role="cell" className="row" style={{ gap: 8, justifyContent: "flex-end" }}>
                {k.set && <Btn sm disabled={busy === `t-${k.name}`} onClick={() => test(k)}>{busy === `t-${k.name}` ? "Testing…" : "Test"}</Btn>}
                {k.set && <Btn sm icon="trash" disabled={busy === k.name} onClick={() => remove(k)} title={`Remove the ${k.label} key`}>Remove</Btn>}
              </span>
            </div>
          ))}
        </div>
      </section>
      <SettingRow icon="check" title="Always on, no key needed" desc="Six free services the Host dossier asks about public addresses">
        <div className="row wrap" style={{ gap: 8 }}>
          {["DNS blocklists", "Shodan InternetDB", "GreyNoise Community", "Certificate transparency (crt.sh)", "Passive DNS", "Team Cymru owner lookups"].map((n) =>
            <Chip key={n} tone="ok" icon="check">{n}</Chip>)}
        </div>
      </SettingRow>
      </SettingGroup>
      <SettingGroup title="SNMP">
        <SnmpProfiles />
      </SettingGroup>
    </>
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
    <section className="card">
      <div className="card-head"><h2>Saved SNMP credentials</h2>
        <span className="muted" style={{ fontSize: "var(--fs-body)" }}>{d?.encrypted ? "Encrypted for your Windows account" : "Stored on this PC"}</span></div>
      {!d || d.profiles.length === 0 ? (
        <div className="dim">None yet. In <button className="linkbtn" onClick={() => go("tools/snmp_walk")}>SNMP walk</button>, fill in a community or v3 user and use "Save these credentials as".</div>
      ) : (
        <div className="col" style={{ gap: 8 }}>
          {d.profiles.map((p) => (
            <div key={p.name} className="row" style={{ gap: 12 }}>
              <b style={{ flex: 1 }}>{p.name}</b>
              <Chip sm>{p.version}</Chip>
              {p.user && <span className="mono muted" style={{ fontSize: "var(--fs-caption)" }}>{p.user}</span>}
              <Btn sm icon="trash" onClick={() => remove(p.name)}>Remove</Btn>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
