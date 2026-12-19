import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react";
import { api, post } from "../api";
import { AddrMenu, DataGrid } from "../grid";
import { useApp } from "../App";
import { ProcAction, ProcessActionDialog, ProcessDetails, useProcess } from "../process";
import { Btn, Chip, FilterChip, PageHead, Search, Tabs, Tile } from "../ui";
import { Icon } from "../icons";
import { BlockButton, BlockDialog, ProgramFile, ownerText, useOwners } from "../security";
import { Flag, Owner, OwnerInfo, countryName, ownerLabel, ownerTitle } from "../flags";
import { ProgIcon, useProgIcons } from "../progicon";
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
interface Group { key: string; title: string; sub: string; rows: Row[]; pid: number | null; internet: number; special?: Special }

/** Sockets Windows does not tie to an ordinary program. They used to top the list as "Unknown" with no word on why. */
type Special = "closing" | "hidden" | "kernel";
const SPECIAL: Record<Special, { title: string; sub: string; why: string }> = {
  closing: { title: "Closing connections", sub: "PID 0 · finished, waiting out TIME WAIT",
    why: "These connections already ended. Windows keeps each one for up to four minutes (TIME WAIT) so late packets are not mistaken for a new connection, and lists them under PID 0 because no program owns them any more. Nothing needs doing; they clear on their own." },
  hidden: { title: "Hidden by Windows", sub: "System or protected process",
    why: "Windows did not say which program owns these sockets. That happens for system and protected processes when NetworkTools runs as a standard user. Start NetworkTools as administrator to see the program behind each one." },
  kernel: { title: "System (Windows kernel)", sub: "PID 4 · file sharing, http.sys, NetBIOS",
    why: "PID 4 is the Windows kernel. Its sockets belong to drivers rather than programs: file and printer sharing (SMB, port 445), NetBIOS (137 to 139), and web services that run through http.sys, such as WinRM and Windows Update delivery. To see which service sits behind an http.sys port, run netsh http show servicestate." },
};
const specialOf = (r: Row): Special | undefined => (r.pid === 0 ? "closing" : r.pid === null ? "hidden" : r.pid === 4 ? "kernel" : undefined);

/** Open connections per process or host over the last two minutes, one sample per refresh (drawn as a sparkline). */
const HISTORY = 60;
function Spark({ values, w = 48, h = 16 }: { values: number[]; w?: number; h?: number }) {
  if (values.length < 2) return <svg className="spark-mini" width={w} height={h} aria-hidden="true" />;
  const hi = Math.max(1, ...values);
  // stretch what we have so far across the width (at least 10 slots, so the first seconds don't look like a spike)
  const slots = Math.max(10, values.length);
  const x = (i: number) => ((i + slots - values.length) / (slots - 1)) * w;
  const y = (n: number) => h - 1 - (n / hi) * (h - 3);
  const d = values.map((n, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(n).toFixed(1)}`).join(" ");
  return (
    <svg className="spark-mini" width={w} height={h} aria-hidden="true">
      <path d={`${d} L${x(values.length - 1).toFixed(1)},${h} L${x(0).toFixed(1)},${h} Z`} fill="var(--accent)" opacity=".15" />
      <path d={d} fill="none" stroke="var(--accent)" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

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
  // per process (name|pid) and per remote address: how many open connections at each refresh
  const hist = useRef(new Map<string, number[]>());
  useEffect(() => {
    if (!snap) return;
    const now = new Map<string, number>();
    snap.rows.forEach((r) => {
      if (!r.remote) return;
      for (const k of [`${r.process}|${r.pid}`, `ip:${r.remote_ip || r.remote}`]) now.set(k, (now.get(k) || 0) + 1);
    });
    const h = hist.current;
    for (const k of new Set([...h.keys(), ...now.keys()])) {
      const next = [...(h.get(k) || []), now.get(k) || 0].slice(-HISTORY);
      if (next.every((n) => n === 0)) h.delete(k); else h.set(k, next);
    }
  }, [snap]);
  const historyOf = (g: Group) => (view === "listening" ? [] : hist.current.get(view === "remote" ? `ip:${g.key}` : g.key) || []);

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
      const special = specialOf(r0);
      const sub = special && view !== "listening" ? SPECIAL[special].sub : view === "listening"
        ? `PID ${r0.pid ?? "—"} · port ${[...new Set(rs.map((r) => r.local_port))].slice(0, 4).join(", ")}`
        : `PID ${r0.pid ?? "—"}${r0.services.length ? ` · ${r0.services.join(", ")}` : internet ? ` · ${internet} to the internet` : ""}`;
      return { key, title: special ? SPECIAL[special].title : r0.process || "Unknown", sub, rows: rs, pid: r0.pid, internet, special };
    }).sort((a, b) => (a.special === "closing" ? 1 : 0) - (b.special === "closing" ? 1 : 0) || (a.special ? 1 : 0) - (b.special ? 1 : 0) || b.rows.length - a.rows.length);
  }, [rows, view]);

  // #/connections/<pid> (from Processes): open that process, in Listening if it only listens.
  // #/connections/listening and #/connections/listening/<pid> (from Overview): the Listening view, with that process open.
  const wanted = useRef<number | null>(null);
  const wantListen = useRef(false);
  useEffect(() => {
    const m = /^listening(?:\/(\d+))?$/.exec(arg || "");
    wantListen.current = !!m;
    if (m) { setExt(false); setProto(""); setQ(""); setView("listening"); setSel(null); }
    const n = Number(m ? m[1] : arg);
    wanted.current = (m ? m[1] : arg) && Number.isInteger(n) && n > 0 ? n : null;
  }, [arg]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!snap || wanted.current === null) return;
    const pid = wanted.current;
    wanted.current = null;
    const mine = snap.rows.filter((r) => r.pid === pid);
    const r = (wantListen.current ? mine.find((x) => !x.remote) : null) || mine.find((x) => x.remote) || mine[0];
    if (!r) { toast(`Process ${pid} has no network connections right now.`, "bad"); return; }
    const v: View = r.remote && !wantListen.current ? "process" : "listening";
    setExt(false); setProto(""); setQ(""); setView(v); setSel(keyOf(r, v));
  }, [snap]); // eslint-disable-line react-hooks/exhaustive-deps

  const owner = useOwners(view === "remote" ? groups.filter((g) => g.rows[0].remote_scope === "public").map((g) => g.rows[0].remote_ip) : []);
  useProgIcons(view === "remote" ? [] : groups.map((g) => g.rows[0].exe));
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
              {view === "remote" || g.special
                ? <Tile icon={view === "remote" ? "globe" : g.special === "closing" ? "history" : g.special === "kernel" ? "settings" : "lock"} size={32} tone={sel === g.key ? "accent" : "neutral"} />
                : <span className={`tile ${sel === g.key ? "accent" : "neutral"}`} style={{ width: 32, height: 32, borderRadius: 8 }}><ProgIcon exe={g.rows[0].exe} service={g.rows[0].services.length > 0} size={20} /></span>}
              <span style={{ minWidth: 0, flex: 1 }}>
                <b className="ellipsis" style={{ display: "block" }}>{g.title}</b>
                {view === "remote" && owner(g.rows[0].remote_ip)
                  ? <small className="owner muted" style={{ display: "flex" }} title={ownerTitle(owner(g.rows[0].remote_ip))}>
                      <Flag cc={owner(g.rows[0].remote_ip)?.country} size={10} /><span className="ellipsis">{ownerLabel(owner(g.rows[0].remote_ip)) || countryName(owner(g.rows[0].remote_ip)?.country)} · {g.sub.split(" · ").slice(1).join(" · ")}</span></small>
                  : <small className="ellipsis muted" style={{ display: "block" }}>{g.sub}</small>}
              </span>
              <span className="li-side">
                <span className="muted" style={{ fontSize: "var(--fs-body)" }} title={`${g.rows.length} ${view === "listening" ? "listening sockets" : "connections"}`}>{g.rows.length}</span>
                {view !== "listening" && <span title="Open connections, last 2 minutes"><Spark values={historyOf(g)} w={40} h={12} /></span>}
              </span>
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
          <RemoteDetail g={selected} history={historyOf(selected)} onPickProcess={(r) => { setView("process"); setSel(keyOf(r, "process")); }} />
        ) : (
          <ProcessDetail g={selected} view={view} onAct={onAct} history={historyOf(selected)} />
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
          render: (r: Row) => <Owner o={owner(r.remote_ip) as OwnerInfo | undefined} /> }]),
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

/** Who a process talks to on the internet, by network owner: "Google LLC × 12, Cloudflare × 3". */
function TalksTo({ rows }: { rows: Row[] }) {
  const ips = rows.filter((r) => r.remote_scope === "public").map((r) => r.remote_ip);
  const owner = useOwners(ips);
  if (!ips.length) return null;
  const by = new Map<string, { o: OwnerInfo; n: number }>();
  ips.forEach((ip) => {
    const o = owner(ip) as OwnerInfo | undefined;
    if (!o) return;
    const k = `${o.country}|${o.as_name || o.asn}`;
    const e = by.get(k) || { o, n: 0 };
    e.n += 1; by.set(k, e);
  });
  const top = [...by.values()].sort((a, b) => b.n - a.n);
  return (
    <div className="row wrap" style={{ gap: 8 }}>
      <span className="muted" style={{ fontSize: "var(--fs-body)" }}>Talks to</span>
      {top.length === 0 && <span className="muted" style={{ fontSize: "var(--fs-body)" }}>Looking up owners…</span>}
      {top.slice(0, 6).map(({ o, n }) => (
        <span key={`${o.country}${o.asn}`} className="chip" title={ownerTitle(o)}><Flag cc={o.country} size={10} />{ownerLabel(o) || countryName(o.country)}{n > 1 ? ` × ${n}` : ""}</span>
      ))}
      {top.length > 6 && <span className="muted" style={{ fontSize: "var(--fs-body)" }}>+{top.length - 6} more</span>}
    </div>
  );
}

function ProcessDetail({ g, view, onAct, history }: { g: Group; view: View; onAct: (pid: number, a: ProcAction) => void; history: number[] }) {
  const { runTool, go } = useApp();
  const { info } = useProcess(g.special ? null : g.pid);
  const r0 = g.rows[0];
  const exe = info?.exe || r0.exe;
  if (g.special) {
    const sp = SPECIAL[g.special];
    return (
      <>
        <div className="row wrap" style={{ gap: 16 }}>
          <Tile icon={g.special === "closing" ? "history" : g.special === "kernel" ? "settings" : "lock"} size={52} tone="neutral" />
          <div style={{ minWidth: 0, flex: 1 }}>
            <span style={{ fontSize: "var(--fs-subtitle)", fontWeight: 600, letterSpacing: "-.01em" }}>{g.title}</span>
            <div className="dim">{g.rows.length} {view === "listening" ? "listening sockets" : "connections"}{g.internet ? ` · ${g.internet} to the internet` : ""}</div>
          </div>
        </div>
        <div className="banner info conn-why"><Icon name="info" size={16} /><span className="grow">{sp.why}</span></div>
        {view !== "listening" && <TalksTo rows={g.rows} />}
        <section className="card flush">
          <div className="card-head"><h2>{view === "listening" ? "Listening ports" : "Connections"}</h2></div>
          <ConnTable rows={g.rows} view={view} />
        </section>
      </>
    );
  }
  return (
    <>
      <div className="row wrap" style={{ gap: 16 }}>
        <span className={`tile ${info?.critical ? "warn" : "accent"}`} style={{ width: 52, height: 52, borderRadius: 12 }}><ProgIcon exe={exe} size={32} service={r0.services.length > 0} /></span>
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
          <span className="row" style={{ gap: 12 }}>
            {view !== "listening" && <span title="Open connections, last 2 minutes"><Spark values={history} w={96} h={20} /></span>}
            <span className="muted" style={{ fontSize: "var(--fs-body)" }}>{g.rows.length} open{g.internet ? ` · ${g.internet} to the internet` : ""} · live</span>
          </span></div>
        {view !== "listening" && g.internet > 0 && <div style={{ padding: "0 var(--sp-4) var(--sp-3)" }}><TalksTo rows={g.rows} /></div>}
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

function RemoteDetail({ g, onPickProcess, history }: { g: Group; onPickProcess: (r: Row) => void; history: number[] }) {
  const { runTool, go } = useApp();
  const ip = g.rows[0].remote_ip;
  const [label, tone] = SCOPE[g.rows[0].remote_scope] || ["—", "neutral"];
  const owner = useOwners([g.rows[0].remote_scope === "public" ? ip : null])(ip);
  const procCount = new Set(g.rows.map((r) => r.process)).size;
  return (
    <>
      <div className="row wrap" style={{ gap: 16 }}>
        <Tile icon="globe" size={52} tone="accent" />
        <div style={{ minWidth: 0, flex: "1 1 460px" }}>
          <div className="row wrap" style={{ gap: 12 }}><span className="mono" style={{ fontSize: "var(--fs-subtitle)", fontWeight: 600 }}>{g.title}</span><Chip tone={tone}>{label}</Chip>
            {owner && (owner.country || owner.as_name) && <span className="chip" title={ownerTitle(owner)}><Flag cc={owner.country} size={10} />{[countryName(owner.country), ownerLabel(owner)].filter(Boolean).join(" · ")}{owner.asn ? ` · AS${owner.asn}` : ""}</span>}
            <span title="Open connections to this address, last 2 minutes"><Spark values={history} w={96} h={20} /></span></div>
          <div className="dim">{g.rows.length} {g.rows.length === 1 ? "connection" : "connections"} from {procCount} {procCount === 1 ? "process" : "processes"}. Select a row to open its process, where you can end or restart it.</div>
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
