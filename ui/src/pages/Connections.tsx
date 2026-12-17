import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react";
import { api, post } from "../api";
import { AddrMenu, DataGrid } from "../grid";
import { useApp } from "../App";
import { ProcAction, ProcessActionDialog, ProcessDetails, useProcess } from "../process";
import { Btn, Chip, FilterChip, PageHead, Search, Tabs, Tile } from "../ui";
import { BlockButton, BlockDialog, ProgramFile, ownerText, useOwners } from "../security";
import { ctxMenu, MenuSpec } from "../menu";
import { BackButton, useBackLayer } from "../nav";

interface Row { pid: number | null; process: string; exe: string; user: string; cmdline: string; parent: string | null; started: number | null;
  services: string[]; protocol: string; family: string; local: string; local_port: number | null; remote: string; remote_ip: string | null;
  remote_scope: string; state: string }
interface Snap { time: number; admin: boolean; rows: Row[]; stats: { established: number; processes: number; listening: number; external: number } }

const SCOPE: Record<string, [string, "ok" | "accent" | "warn" | "neutral"]> = {
  public: ["Internet", "warn"], private: ["Local network", "ok"], loopback: ["This PC", "neutral"], link_local: ["Link-local", "neutral"],
  multicast: ["Multicast", "neutral"],
};

type View = "process" | "remote" | "listening";
/** Right-click menu for one connection row, provided by the page so every table on it shares one. */
const RowMenuCtx = createContext<(r: Row) => MenuSpec | null>(() => null);
interface Group { key: string; title: string; sub: string; rows: Row[]; pid: number | null; internet: number }

/** Split view: a quiet list on the left, everything about the selected process or host on the right.
 *  End and Restart live only in the detail pane, next to what they act on. */
export default function Connections({ arg }: { arg?: string }) {
  const [snap, setSnap] = useState<Snap | null>(null);
  const [paused, setPaused] = useState(false);
  const [view, setView] = useState<View>("process");
  const [ext, setExt] = useState(false);
  const [proto, setProto] = useState("");
  const [q, setQ] = useState("");
  const [sel, setSel] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const [act, setAct] = useState<{ pid: number; action: ProcAction } | null>(null);
  const [blocking, setBlocking] = useState<{ kind: "ip" | "program"; target: string; label: string } | null>(null);
  const { toast, go, runTool } = useApp();

  useEffect(() => {
    if (paused) return;
    let alive = true;
    const tick = () => api<Snap>("/api/connections").then((s) => { if (alive) { setSnap(s); setErr(""); } }).catch((e) => alive && setErr(e.message));
    tick();
    const t = setInterval(tick, 2000);
    return () => { alive = false; clearInterval(t); };
  }, [paused]);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (snap?.rows || []).filter((r) => {
      if (view === "listening" && r.state !== "Listen" && !(r.protocol === "UDP" && !r.remote)) return false;
      if (view !== "listening" && !r.remote) return false;
      if (ext && r.remote_scope !== "public") return false;
      if (proto && r.protocol !== proto) return false;
      if (!needle) return true;
      return [r.process, r.local, r.remote, r.exe, r.state, String(r.pid), ...r.services].some((v) => v && v.toLowerCase().includes(needle));
    });
  }, [snap, view, ext, proto, q]);

  const keyOf = (r: Row, v: View) => (v === "remote" ? (r.remote_ip || r.remote) : `${r.process}|${r.pid}`);
  const groups = useMemo<Group[]>(() => {
    const m = new Map<string, Row[]>();
    rows.forEach((r) => { const k = keyOf(r, view); m.set(k, [...(m.get(k) || []), r]); });
    return [...m.entries()].map(([key, rs]) => {
      const internet = rs.filter((r) => r.remote_scope === "public").length;
      if (view === "remote") {
        const procs = [...new Set(rs.map((r) => r.process))];
        return { key, title: key, sub: `${(SCOPE[rs[0].remote_scope] || ["—"])[0]} · ${procs.slice(0, 2).join(", ")}${procs.length > 2 ? ` +${procs.length - 2}` : ""}`, rows: rs, pid: null, internet };
      }
      const r0 = rs[0];
      const sub = view === "listening"
        ? `PID ${r0.pid ?? "—"} · port ${[...new Set(rs.map((r) => r.local_port))].slice(0, 4).join(", ")}`
        : `PID ${r0.pid ?? "—"}${r0.services.length ? ` · ${r0.services.join(", ")}` : internet ? ` · ${internet} to the internet` : ""}`;
      return { key, title: r0.process || "Unknown", sub, rows: rs, pid: r0.pid, internet };
    }).sort((a, b) => b.rows.length - a.rows.length);
  }, [rows, view]);

  // #/connections/<pid> (from Processes): open that process, in Listening if it only listens
  const wanted = useRef<number | null>(null);
  useEffect(() => { const n = Number(arg); wanted.current = arg && Number.isInteger(n) && n > 0 ? n : null; }, [arg]);
  useEffect(() => {
    if (!snap || wanted.current === null) return;
    const pid = wanted.current;
    wanted.current = null;
    const mine = snap.rows.filter((r) => r.pid === pid);
    const r = mine.find((x) => x.remote) || mine[0];
    if (!r) { toast(`Process ${pid} has no network connections right now.`, "bad"); return; }
    const v: View = r.remote ? "process" : "listening";
    setExt(false); setProto(""); setQ(""); setView(v); setSel(keyOf(r, v));
  }, [snap]); // eslint-disable-line react-hooks/exhaustive-deps

  const selected = groups.find((g) => g.key === sel) || null;
  // a selected process or host is a back step: Back button, Esc, Alt+Left, mouse Back and the breadcrumb return to the full list
  const closeDetail = () => setSel(null);
  useBackLayer(!!selected, selected?.title || "", closeDetail);
  const backLabel = view === "remote" ? "All remote hosts" : view === "listening" ? "All listening ports" : "All connections";
  const s = snap?.stats;
  const onAct = (pid: number, action: ProcAction) => setAct({ pid, action });
  const switchView = (v: View) => { setView(v); setSel(null); };

  // right-click menus: a process or host in the list, and any connection row
  const copy = (v: string, what: string) => { navigator.clipboard.writeText(v); toast(`Copied the ${what}`); };
  const blockIp = (ip: string | null, scope: string) => !!ip && scope !== "loopback" &&
    { icon: "lock", label: `Block ${ip}`, title: "Block all traffic to and from it in Windows Firewall", onClick: () => setBlocking({ kind: "ip", target: ip, label: ip }) };
  const hostItems = (ip: string) => [
    { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(ip)}`) },
    { icon: "route", label: "Traceroute", onClick: () => runTool("traceroute", { host: ip }) },
  ];
  const groupMenu = (g: Group): MenuSpec => {
    const r0 = g.rows[0];
    if (view === "remote") {
      const ip = r0.remote_ip;
      return { label: `Actions for ${g.title}`, head: g.title, width: 240, items: [
        { icon: "info", label: sel === g.key ? "Hide details" : "Details", onClick: () => setSel(sel === g.key ? null : g.key) },
        ...(ip ? hostItems(ip) : []),
        "-", blockIp(ip, r0.remote_scope),
        "-", { icon: "copy", label: "Copy address", onClick: () => copy(g.title, "address") },
      ] };
    }
    const pid = g.pid;
    return { label: `Actions for ${g.title}`, head: `${g.title}${pid ? ` · PID ${pid}` : ""}`, width: 240, items: [
      { icon: "info", label: sel === g.key ? "Hide details" : "Details", onClick: () => setSel(sel === g.key ? null : g.key) },
      !!pid && { icon: "cpu", label: "Go to process", onClick: () => go(`processes/${pid}`) },
      { icon: "capture", label: "Capture its traffic", onClick: () => runTool("packet_capture", { process: g.title }, false) },
      "-",
      !!pid && { icon: "refresh", label: "Restart", onClick: () => onAct(pid, "restart") },
      !!pid && { icon: "stop", label: r0.services.length ? "Stop service" : "End process", danger: true, onClick: () => onAct(pid, "terminate") },
      !!r0.exe && { icon: "lock", label: "Block its network access", onClick: () => setBlocking({ kind: "program", target: r0.exe, label: g.title }) },
      "-",
      !!r0.exe && { icon: "folder", label: "Open file location", onClick: () => { post("/api/reveal", { path: r0.exe }).catch((e) => toast(e.message, "bad")); } },
      !!r0.exe && { icon: "copy", label: "Copy program path", onClick: () => copy(r0.exe, "program path") },
    ] };
  };
  const rowMenu = (r: Row): MenuSpec => {
    const ep = r.remote || r.local;
    return { label: `Actions for ${r.process} ${ep}`, head: `${r.process || "Unknown"} · ${ep}`, width: 250, items: [
      !!r.pid && { icon: "cpu", label: "Go to process", onClick: () => go(`processes/${r.pid}`) },
      !!r.pid && view !== "process" && { icon: "connections", label: "Show its connections", onClick: () => { setView(r.remote ? "process" : "listening"); setSel(`${r.process}|${r.pid}`); } },
      !!r.remote_ip && view !== "remote" && { icon: "globe", label: "Show this remote host", onClick: () => { setView("remote"); setSel(r.remote_ip); } },
      ...(r.remote_ip ? ["-" as const, ...hostItems(r.remote_ip)] : []),
      "-", blockIp(r.remote_ip, r.remote_scope),
      "-",
      !!r.remote && { icon: "copy", label: "Copy remote address", onClick: () => copy(r.remote, "remote address") },
      { icon: "copy", label: "Copy local address", onClick: () => copy(r.local, "local address") },
      { icon: "copy", label: "Copy row", onClick: () => copy([r.process, r.pid, r.protocol, r.local, r.remote, r.state].filter((x) => x !== null && x !== "").join("\t"), "row") },
    ] };
  };

  return (
    <div className="page conn-page">
      <PageHead title="Connections" sub="Every connection on this PC, the program behind it and where it goes."
        tabs={<Tabs label="Group by" reorderKey="connections" value={view} onChange={(v) => switchView(v as View)} items={[
          { id: "process", label: "Processes", icon: "cpu" }, { id: "remote", label: "Remote hosts", icon: "globe" }, { id: "listening", label: "Listening", icon: "lan" }]} />}>
        <span className="muted" style={{ fontSize: "var(--fs-body)" }}>{paused ? "Paused" : snap ? `Live · updated ${new Date(snap.time * 1000).toLocaleTimeString()}` : "Live"}</span>
        <Btn icon={paused ? "play" : "stop"} onClick={() => setPaused(!paused)}>{paused ? "Resume" : "Pause"}</Btn>
      </PageHead>
    <RowMenuCtx.Provider value={rowMenu}>
    <div className="splitview boxed">
      <aside className="listpane" aria-label="Connections list">
        <div className="listpane-head">
          <Search value={q} onChange={setQ} placeholder="Filter by process, address or port" />
          <div className="row wrap" style={{ gap: 8 }}>
            <FilterChip label="Internet only" icon="globe" on={ext} onClick={() => setExt(!ext)} />
            <FilterChip label="TCP" on={proto === "TCP"} onClick={() => setProto(proto === "TCP" ? "" : "TCP")} />
            <FilterChip label="UDP" on={proto === "UDP"} onClick={() => setProto(proto === "UDP" ? "" : "UDP")} />
          </div>
        </div>
        <div className="listpane-body" role="listbox" aria-label={view === "remote" ? "Remote hosts" : "Processes"}>
          {snap && groups.length === 0 && <div className="empty">Nothing matches these filters.</div>}
          {groups.map((g) => (
            <button key={g.key} type="button" role="option" aria-selected={sel === g.key} className={`li ${sel === g.key ? "on" : ""}`} onClick={() => setSel(sel === g.key ? null : g.key)}
              {...ctxMenu(() => groupMenu(g))}>
              <Tile icon={view === "remote" ? "globe" : "cpu"} size={32} tone={sel === g.key ? "accent" : "neutral"} />
              <span style={{ minWidth: 0, flex: 1 }}>
                <b className="ellipsis" style={{ display: "block" }}>{g.title}</b>
                <small className="ellipsis muted" style={{ display: "block" }}>{g.sub}</small>
              </span>
              <span className="muted" style={{ fontSize: "var(--fs-body)" }}>{g.rows.length}</span>
            </button>
          ))}
        </div>
        <div className="listpane-foot muted">{groups.length} {view === "remote" ? "hosts" : "processes"}</div>
      </aside>

      <section className="detailpane" aria-label="Details">
        {snap && !snap.admin && (
          <div className="banner accent"><span className="grow">Running as a standard user. Some system processes may show without a name. Start NetworkTools as administrator to see all of them.</span></div>
        )}
        {err && <div className="banner bad">{err}</div>}
        {selected && <BackButton label={backLabel} onClick={closeDetail} />}
        {!selected ? (
          <AllConnections rows={rows} view={view} stats={s} onPick={(r) => setSel(keyOf(r, view))} />
        ) : view === "remote" ? (
          <RemoteDetail g={selected} onPickProcess={(r) => { setView("process"); setSel(keyOf(r, "process")); }} />
        ) : (
          <ProcessDetail g={selected} view={view} onAct={onAct} />
        )}
      </section>
      {act && <ProcessActionDialog pid={act.pid} action={act.action} onClose={() => setAct(null)} />}
      {blocking && <BlockDialog {...blocking} onClose={() => setBlocking(null)} />}
    </div>
    </RowMenuCtx.Provider>
    </div>
  );
}

function ConnTable({ rows, view, showProcess, onPick }: { rows: Row[]; view: View; showProcess?: boolean; onPick?: (r: Row) => void }) {
  const owner = useOwners(view === "listening" ? [] : rows.filter((r) => r.remote_scope === "public").map((r) => r.remote_ip));
  const rowMenu = useContext(RowMenuCtx);
  return (
    <DataGrid<Row> id={`conn-${view}${showProcess ? "-all" : ""}`} rows={rows} onRowClick={onPick} rowMenu={rowMenu} search={rows.length > 15} pageSize={500}
      rowKey={(r, i) => `${r.protocol}${r.local}${r.remote}${r.pid}${i}`} empty="No connections match these filters."
      noun={view === "listening" ? ["listening port", "listening ports"] : ["socket (all states)", "sockets (all states)"]} cols={[
        ...(showProcess ? [{ key: "process", label: "Process", render: (r: Row) => <span className="stack" style={{ maxWidth: 220 }}><b className="ellipsis" style={{ fontWeight: 600, display: "block" }} title={r.exe || r.process}>{r.process}</b><small>PID {r.pid ?? "—"}{r.services.length ? ` · ${r.services.join(", ")}` : ""}</small></span> }] : []),
        { key: "remote", label: view === "listening" ? "Bound to" : "Remote", mono: true, addr: false,
          value: (r: Row) => r.remote || (view === "listening" ? r.local.replace(/:\d+$/, "") : ""),
          render: (r: Row) => <span className="addrcell nowrap">{r.remote || (view === "listening" ? r.local.replace(/:\d+$/, "") : "—")}{r.remote_ip && <AddrMenu value={r.remote_ip} kind="ip" />}</span> },
        { key: "protocol", label: "Protocol" },
        { key: "local", label: "Local", mono: true, addr: false },
        ...(view === "listening" ? [] : [{ key: "owner", label: "Owner", value: (r: Row) => ownerText(owner(r.remote_ip)),
          render: (r: Row) => { const t = ownerText(owner(r.remote_ip)); return t ? <span className="ellipsis" style={{ maxWidth: 200, display: "inline-block" }} title={t}>{t}</span> : <span className="muted">—</span>; } }]),
        { key: "remote_scope", label: "Where", value: (r: Row) => (r.remote ? (SCOPE[r.remote_scope] || ["—"])[0] : ""),
          render: (r: Row) => { const [label, tone] = SCOPE[r.remote_scope] || ["—", "neutral"]; return r.remote ? <Chip tone={tone}>{label}</Chip> : <span className="muted">—</span>; } },
        { key: "state", label: "State", render: (r: Row) => <span className="nowrap">{r.state}</span> },
      ]} />
  );
}

function AllConnections({ rows, view, stats, onPick }: { rows: Row[]; view: View; stats?: Snap["stats"]; onPick: (r: Row) => void }) {
  return (
    <>
      <div className="grid g4">
        {([["Established", stats?.established], ["Processes", stats?.processes], ["Listening ports", stats?.listening], ["To the internet", stats?.external]] as [string, number | undefined][]).map(([t, v]) => (
          <section key={t} className="card stat-card"><div className="stat-label">{t}</div><div className="stat">{v ?? "—"}</div></section>
        ))}
      </div>
      <div className="row wrap" style={{ gap: 12 }}>
        <h2 style={{ margin: 0, fontSize: "var(--fs-title)" }}>{view === "listening" ? "Listening" : "All connections"}</h2>
        <span className="muted" style={{ fontSize: "var(--fs-body)" }}>Select a {view === "remote" ? "host" : "process"} on the left, or a row, for details and actions.</span>
      </div>
      <ConnTable rows={rows} view={view} showProcess onPick={onPick} />
    </>
  );
}

function ProcessDetail({ g, view, onAct }: { g: Group; view: View; onAct: (pid: number, a: ProcAction) => void }) {
  const { runTool, go } = useApp();
  const { info } = useProcess(g.pid);
  const r0 = g.rows[0];
  const exe = info?.exe || r0.exe;
  return (
    <>
      <div className="row wrap" style={{ gap: 16 }}>
        <Tile icon="cpu" size={52} tone={info?.critical ? "warn" : "accent"} />
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="row wrap" style={{ gap: 12 }}>
            <span style={{ fontSize: "var(--fs-subtitle)", fontWeight: 600, letterSpacing: "-.01em" }}>{g.title}</span>
            {info?.is_service && <Chip tone="accent">Windows service</Chip>}
            {info?.critical && <Chip tone="warn">Core Windows process</Chip>}
            {info?.needs_admin && <Chip tone="warn" icon="lock">Needs admin</Chip>}
          </div>
          <div className="dim ellipsis">PID {g.pid ?? "—"}{info?.started ? ` · started ${new Date(info.started * 1000).toLocaleString()}` : ""}{exe ? ` · ${exe}` : ""}</div>
        </div>
        {g.pid ? (
          <div className="row" style={{ gap: 8 }}>
            <Btn icon="refresh" disabled={!info?.can_restart} onClick={() => onAct(g.pid!, "restart")}
              title={info ? (info.can_restart ? "End it and start it again" : info.warnings[0]) : "Reading process…"}>Restart</Btn>
            <Btn kind="danger" icon="stop" disabled={!info?.can_act} onClick={() => onAct(g.pid!, "terminate")}
              title={info ? (info.can_act ? "End this process" : info.warnings[0]) : "Reading process…"}>{info?.is_service ? "Stop service" : "End process"}</Btn>
          </div>
        ) : null}
      </div>

      <section className="card flush">
        <div className="card-head"><h2>{view === "listening" ? "Listening ports" : "Connections"}</h2>
          <span className="muted" style={{ fontSize: "var(--fs-body)" }}>{g.rows.length} open{g.internet ? ` · ${g.internet} to the internet` : ""} · live</span></div>
        <ConnTable rows={g.rows} view={view} />
      </section>

      <div className="grid g2">
        <section className="card">
          <div className="card-head"><h2>Process</h2></div>
          <ProcessDetails key={`${g.pid}`} pid={g.pid} onPick={(pid) => go(`processes/${pid}`)} />
        </section>
        <section className="card">
          <div className="card-head"><h2>Next steps</h2></div>
          <div className="col" style={{ gap: 8, alignItems: "flex-start" }}>
            {g.pid ? <Btn icon="cpu" onClick={() => go(`processes/${g.pid}`)}>Open in Processes</Btn> : null}
            <Btn icon="capture" onClick={() => runTool("packet_capture", { process: g.title }, false)}>Capture its traffic</Btn>
            <Btn icon="shield" onClick={() => go("tools/persistence_check")}>Open Persistence check</Btn>
            {exe && <Btn kind="ghost" icon="copy" onClick={() => navigator.clipboard.writeText(exe)}>Copy program path</Btn>}
          </div>
        </section>
      </div>
      {g.pid ? (
        <section className="card">
          <div className="card-head"><h2>Program file</h2><span className="muted" style={{ fontSize: "var(--fs-body)" }}>Signature, hash and reputation</span></div>
          <ProgramFile pid={g.pid} name={g.title} />
        </section>
      ) : null}
    </>
  );
}

function RemoteDetail({ g, onPickProcess }: { g: Group; onPickProcess: (r: Row) => void }) {
  const { runTool, go } = useApp();
  const ip = g.rows[0].remote_ip;
  const [label, tone] = SCOPE[g.rows[0].remote_scope] || ["—", "neutral"];
  const owner = useOwners([g.rows[0].remote_scope === "public" ? ip : null])(ip);
  return (
    <>
      <div className="row wrap" style={{ gap: 16 }}>
        <Tile icon="globe" size={52} tone="accent" />
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="row wrap" style={{ gap: 12 }}><span className="mono" style={{ fontSize: "var(--fs-subtitle)", fontWeight: 600 }}>{g.title}</span><Chip tone={tone}>{label}</Chip>
            {owner && <Chip tone="neutral" title={owner.prefix ? `${owner.prefix} · AS${owner.asn}` : undefined}>{ownerText(owner)}{owner.asn ? ` · AS${owner.asn}` : ""}</Chip>}</div>
          <div className="dim">{g.rows.length} connections from {new Set(g.rows.map((r) => r.process)).size} processes. Select a row to open its process, where you can end or restart it.</div>
        </div>
        {ip && (
          <div className="row" style={{ gap: 8 }}>
            <Btn icon="route" onClick={() => runTool("traceroute", { host: ip })}>Traceroute</Btn>
            <Btn icon="investigate" onClick={() => go(`investigate/${encodeURIComponent(ip)}`)}>Host dossier</Btn>
            {g.rows[0].remote_scope !== "loopback" && <BlockButton kind="ip" target={ip} label={ip} />}
          </div>
        )}
      </div>
      <ConnTable rows={g.rows} view="remote" showProcess onPick={onPickProcess} />
    </>
  );
}
