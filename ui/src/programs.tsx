import { Fragment, useEffect, useState } from "react";
import { api, del, onEvent, post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { Btn, Chip, Collapsible, Tile } from "./ui";

// External programs (Nmap, Npcap, Wireshark, TestDisk, Windows File Recovery, Chrome or Edge, rpcclient).
// The engine's programs.py describes each one; this file shows them the same way on every tool page and in
// Settings > Add-ons: what is missing and what it unlocks first, then Install / Download / Browse, with the
// manual steps folded underneath.

export interface Way { title: string; steps: string[]; install: string; link: string; link_label: string; needs_winget: boolean; recommended: boolean }
export interface Program { id: string; name: string; enables: string; found: string | null; custom: string | null;
  used_by: { id: string; name: string }[]; ways: Way[]; browse: string[]; detail: string }
interface ProgramsState { programs: Program[]; winget: boolean; wsl: boolean /* a WSL distribution answered */; winget_help: string; windows: boolean }

// One shared copy for every panel on the page, read again after an install finishes or Check again.
let cache: ProgramsState | null = null;
let loading: Promise<void> | null = null;
const subs = new Set<(s: ProgramsState) => void>();

export function refreshPrograms(fresh = false): Promise<void> {
  loading = api<ProgramsState>(`/api/programs${fresh ? "?fresh=1" : ""}`)
    .then((s) => { cache = s; subs.forEach((f) => f(s)); })
    .catch(() => {})
    .finally(() => { loading = null; });
  return loading;
}

function setOne(p: Program) {
  if (!cache) return;
  cache = { ...cache, programs: cache.programs.map((x) => (x.id === p.id ? p : x)) };
  subs.forEach((f) => f(cache!));
}

onEvent((m) => {
  if (m.type === "job" && (m.job?.tool === "install_component" || m.job?.tool === "uninstall_addon") && m.job.status && m.job.status !== "running") refreshPrograms(true);
  if (m.type === "hello") refreshPrograms();
});

export function usePrograms(): ProgramsState | null {
  const [s, setS] = useState<ProgramsState | null>(cache);
  useEffect(() => {
    subs.add(setS);
    if (!cache && !loading) refreshPrograms();
    return () => { subs.delete(setS); };
  }, []);
  return s;
}

const isWslItem = (item: string) => item === "wsl" || item === "rpcclient_wsl";

/** Install / Download / Browse for one program. The recommended way's action comes first. */
function Actions({ p, st, sm = true }: { p: Program; st: ProgramsState; sm?: boolean }) {
  const { runTool, toast } = useApp();
  const [busy, setBusy] = useState(false);
  const ways = [...p.ways].sort((a, b) => Number(b.recommended) - Number(a.recommended));
  const canInstall = (w: Way) => !!w.install && st.windows && (isWslItem(w.install) ? true : st.winget);
  // rpcclient: once WSL has a Linux distribution, the next step is the Samba tools, not WSL itself
  const install = (st.wsl && ways.find((w) => w.install === "rpcclient_wsl")) || ways.find(canInstall);
  const link = ways.find((w) => w.link);
  const browse = async () => {
    setBusy(true);
    try {
      const r = await post<Program & { cancelled?: boolean }>(`/api/programs/${p.id}/browse`, {});
      if (!r.cancelled) { setOne(r); toast(`${p.name}: using ${r.found}`); refreshPrograms(); }
    } catch (e: any) { toast(e.message, "bad"); } finally { setBusy(false); }
  };
  return (
    <span className="row wrap" style={{ gap: 8 }}>
      {install &&
        <Btn sm={sm} kind={install.recommended ? "primary" : "secondary"} icon="download" onClick={() => runTool("install_component", { item: install.install }, true)}
          title={install.needs_winget ? "Installs with Windows Package Manager (winget)" : undefined}>
          {installLabel(p, install)}</Btn>}
      {link && <a className={`btn ${sm ? "sm" : ""} ${link.recommended && !install?.recommended ? "primary" : ""}`} href={link.link} target="_blank" rel="noreferrer"
        title={`Opens ${link.link} in your browser`}><Icon name="external" size={16} />Download</a>}
      {p.browse.length > 0 && st.windows && <Btn sm={sm} icon="folder" onClick={browse} disabled={busy}
        title={`Point NetworkTools at ${p.browse.join(" or ")} (the file picker may open behind this window)`}>{busy ? "Choosing…" : "Browse…"}</Btn>}
    </span>
  );
}

function installLabel(p: Program, w: Way): string {
  if (w.install === "wsl") return "Install WSL with Ubuntu";
  if (w.install === "rpcclient_wsl") return "Install Samba tools in WSL";
  if (w.install === "chrome") return "Install Chrome";
  if (w.install === "wireshark" && p.id === "npcap") return "Install Wireshark (includes Npcap)";
  return `Install ${p.name}`;
}

/** Every way to get the program, with its steps: shown folded under the panel and in Settings. */
export function HowToGet({ p, st }: { p: Program; st: ProgramsState }) {
  const { runTool } = useApp();
  const wingetMissing = st.windows && !st.winget && p.ways.some((w) => w.needs_winget);
  return (
    <div className="prog-ways">
      {wingetMissing && <div className="banner warn" style={{ marginBottom: 12 }}><span className="grow">
        Windows Package Manager (winget) isn't installed, so the Install buttons are hidden. Use the download below, or get
        App Installer (which includes winget) from <a href={st.winget_help} target="_blank" rel="noreferrer">Microsoft Store</a>.</span></div>}
      {p.ways.map((w) => (
        <div key={w.title} className="prog-way">
          <div className="row wrap" style={{ gap: 8 }}>
            <b>{w.title}</b>{w.recommended && <Chip sm tone="accent">Recommended</Chip>}
            <span className="row wrap" style={{ gap: 8, marginLeft: "auto" }}>
              {w.install && st.windows && (isWslItem(w.install) || st.winget) &&
                <Btn sm icon="download" onClick={() => runTool("install_component", { item: w.install }, true)}>{installLabel(p, w)}</Btn>}
              {w.link && <a className="btn sm" href={w.link} target="_blank" rel="noreferrer"><Icon name="external" size={16} />{w.link_label || "Open"}</a>}
            </span>
          </div>
          {w.steps.length > 0 && <ol className="prog-steps">{w.steps.map((s, i) => <li key={i}>{s.replace(/^\d+\.\s*/, "")}</li>)}</ol>}
        </div>
      ))}
      {p.browse.length > 0 && <p className="muted" style={{ fontSize: "var(--fs-caption)", margin: "8px 0 0" }}>
        Already have it somewhere else? Press Browse… and pick {p.browse.join(" or ")}.</p>}
      {p.detail && <p className="muted" style={{ fontSize: "var(--fs-caption)", margin: "8px 0 0" }}>{p.detail}</p>}
    </div>
  );
}

/** The "needs X" panel: one per missing program, with what it unlocks, the main actions, and folded steps.
 *  `anyOf` says that one of the programs is enough (Deleted files: PhotoRec or Windows File Recovery). */
export function ProgramPanel({ ids, required = false, anyOf = false, title, compact = false, status, dismissKey }: {
  ids: string[]; required?: boolean; anyOf?: boolean; title?: string; compact?: boolean; status?: string; dismissKey?: string }) {
  const st = usePrograms();
  const hideKey = dismissKey ? `nt-hide-programs-${dismissKey}-${[...ids].sort().join("+")}` : "";
  const [hidden, setHidden] = useState(() => !!hideKey && localStorage.getItem(hideKey) === "1");
  // An optional suggestion shows in full the first time only; after that it is one slim line above the tool.
  const seenKey = hideKey ? hideKey.replace("nt-hide-programs-", "nt-seen-programs-") : "";
  const [slim, setSlim] = useState(() => !required && !!seenKey && localStorage.getItem(seenKey) === "1");
  useEffect(() => { if (!required && seenKey) localStorage.setItem(seenKey, "1"); }, [required, seenKey]);
  if (!st || hidden) return null;
  const missing = ids.map((id) => st.programs.find((p) => p.id === id)).filter((p): p is Program => !!p && !p.found);
  if (!missing.length) return null;
  const head = title || (required
    ? (anyOf && missing.length > 1 ? `Needs ${missing.map((p) => p.name).join(" or ")}` : `Needs ${missing.map((p) => p.name).join(" and ")}`)
    : `Works better with ${missing.map((p) => p.name).join(" and ")}`);
  const hide = () => { localStorage.setItem(hideKey, "1"); setHidden(true); };
  if (slim) return (
    <section className="setup prog-panel compact optional slim" role="status">
      <Icon name="install" size={16} />
      <span className="grow ellipsis" title={missing.map((p) => p.enables).join(" ")}><b>{head}</b>
        <span className="dim"> · {missing.map((p) => p.enables).join(" ")}</span></span>
      <Btn sm onClick={() => setSlim(false)} title="Show what it unlocks and how to get it">How to get it</Btn>
      {hideKey && <button type="button" className="iconbtn" title="Hide this suggestion (Settings > Add-ons still lists it)" aria-label="Hide this suggestion"
        onClick={hide}><Icon name="x" size={16} /></button>}
    </section>
  );
  return (
    <section className={`setup prog-panel ${compact || !required ? "compact" : "card"} ${required ? "" : "optional"}`} role="status">
      <div className="row" style={{ gap: 16, alignItems: "flex-start", width: "100%" }}>
        <Tile icon="install" size={compact || !required ? 32 : 40} tone={required ? "warn" : "accent"} />
        <div className="grow" style={{ minWidth: 0 }}>
          <div className="row" style={{ gap: 8 }}><b className="grow">{head}</b>
            {hideKey && <button type="button" className="iconbtn" title="Hide this suggestion (Settings > Add-ons still lists it)" aria-label="Hide this suggestion"
              onClick={hide}><Icon name="x" size={16} /></button>}</div>
          {status && required && <p>{status}</p>}
          {missing.map((p) => (
            <Fragment key={p.id}>
              <div className="prog-line row wrap">
                <span className="grow" style={{ minWidth: 200 }}>{missing.length > 1 && <b>{p.name}: </b>}{(!title || missing.length > 1) && <span className="dim">{p.enables}</span>}</span>
                <Actions p={p} st={st} />
              </div>
              <Collapsible variant="inline" title={missing.length > 1 ? `How to get ${p.name}` : "How to get it"} hint="download links and manual steps">
                <HowToGet p={p} st={st} />
              </Collapsible>
            </Fragment>
          ))}
        </div>
      </div>
    </section>
  );
}

/** Settings > Add-ons: every program, found or not, with the same actions. */
export function ProgramsCard() {
  const st = usePrograms();
  const { go, toast } = useApp();
  const [checking, setChecking] = useState(false);
  const check = async () => { setChecking(true); await refreshPrograms(true); setChecking(false); toast("Checked again"); };
  const clear = async (p: Program) => {
    try { setOne(await del<Program>(`/api/programs/${p.id}/path`)); toast(`${p.name}: back to automatic search`); }
    catch (e: any) { toast(e.message, "bad"); }
  };
  const found = st?.programs.filter((p) => p.found).length ?? 0;
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head wrap"><h2>Required programs</h2>
        {st && <Chip tone={found === st.programs.length ? "ok" : "warn"}>{found} of {st.programs.length} found</Chip>}
        <span className="row" style={{ gap: 8, marginLeft: "auto" }}>
          <Btn sm icon="refresh" onClick={check} disabled={checking} title="Look for every program again, including inside WSL">{checking ? "Checking…" : "Check again"}</Btn>
        </span>
      </div>
      <p className="dim" style={{ marginTop: 0 }}>Free programs NetworkTools uses for some features. Each tool works without the others; this list shows what each one unlocks.</p>
      {!st ? <div className="muted">Checking…</div> : (
        <div className="prog-list">
          {st.programs.map((p) => (
            <div key={p.id} className="prog-row">
              <div className="row wrap" style={{ gap: 12, alignItems: "flex-start" }}>
                <Tile icon={p.found ? "check" : "install"} size={32} tone={p.found ? "ok" : "warn"} />
                <div style={{ flex: "1 1 340px", minWidth: 0 }}>
                  <div className="row wrap" style={{ gap: 8 }}><b>{p.name}</b>
                    {p.found ? <Chip sm tone="ok" icon="check">Found</Chip> : <Chip sm tone="warn">Not found</Chip>}
                    {p.custom && <Chip sm title="Chosen with Browse">Chosen location</Chip>}
                  </div>
                  <div className="dim" style={{ fontSize: "var(--fs-body)" }}>{p.enables}</div>
                  {p.found && <div className="mono muted ellipsis" style={{ fontSize: "var(--fs-caption)" }} title={p.found}>{p.found}</div>}
                  <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Used by {p.used_by.map((u, i) => (
                    <Fragment key={u.id}>{i > 0 && ", "}<a href={u.id === "watch" ? "#/monitor/watch" : u.id === "investigate" ? "#/investigate" : `#/tools/${u.id}`}
                      onClick={(e) => { e.preventDefault(); go(u.id === "watch" ? "monitor/watch" : u.id === "investigate" ? "investigate" : `tools/${u.id}`); }}>{u.name}</a></Fragment>))}</div>
                </div>
                <span className="row wrap" style={{ gap: 8, marginLeft: "auto" }}>
                  {!p.found && <Actions p={p} st={st} />}
                  {p.found && p.browse.length > 0 && st.windows && !p.custom && <Actions p={{ ...p, ways: [] }} st={st} />}
                  {p.custom && <Btn sm icon="x" onClick={() => clear(p)} title="Forget the chosen location and search automatically">Clear location</Btn>}
                </span>
              </div>
              <Collapsible variant="inline" title="How to get it" hint="download links and manual steps" storeKey={`prog-${p.id}`}>
                <HowToGet p={p} st={st} />
              </Collapsible>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
