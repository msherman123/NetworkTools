import { useEffect, useMemo, useRef, useState } from "react";
import { api, del, post } from "../api";
import { useApp } from "../App";
import { Col, DataGrid, RowMenu } from "../grid";
import { MenuEntry } from "../menu";
import { Icon } from "../icons";
import { Ended, ProcAction, ProcessActionDialog, ProcessDetails, ProcResult, StartAgainDialog, useEnded, useProcess } from "../process";
import { Btn, Chip, PageHead, Segmented, Tabs, Tile } from "../ui";
import { ProgIcon, useProgIcons } from "../progicon";
import { ProgramFile } from "../security";
import { BackButton, useBackLayer } from "../nav";

interface PRow {
  pid: number; ppid: number | null; name: string; exe: string; user: string; cmdline: string; started: number | null; status: string;
  threads: number | null; memory_mb: number | null; cpu: number | null; services: string[]; connections: number; internet: number;
  listening: number; mine: boolean; protected: string;
}
interface PList { time: number; admin: boolean; rows: PRow[];
  stats: { total: number; services: number; network: number; internet: number; mine: number; memory_mb: number; ram_mb?: number } }
/** A table row: one process, or one program with all its processes under it (kids). */
interface GRow extends PRow { kids?: GRow[]; gkey: string; child?: boolean }
// what one of a program's processes does, from its command line: Chrome, Edge and Electron apps say --type=renderer and so on
const role = (cmd: string) => { const m = /--type=([\w-]+)/.exec(cmd); return m ? m[1].replace(/-/g, " ") : ""; };

type View = "all" | "mine" | "services" | "network";
const VIEWS: Record<View, (r: PRow) => boolean> = {
  all: () => true,
  mine: (r) => r.mine,
  services: (r) => r.services.length > 0,
  network: (r) => r.connections > 0 || r.listening > 0,
};
const BACK_LABEL: Record<View, string> = { all: "All processes", mine: "Your account's processes", services: "All services", network: "Processes using the network" };
const ENDS = (r: { services: string[] }) => (r.services.length ? "Stop service" : "End process");
const netText = (r: PRow) => [r.connections && `${r.connections} open`, r.internet && `${r.internet} internet`, r.listening && `${r.listening} listening`]
  .filter(Boolean).join(" · ");
const mb = (v: number) => (v >= 1024 ? `${(v / 1024).toFixed(1)} GB` : `${v.toFixed(v < 10 ? 1 : 0)} MB`);
// high use is coloured: CPU as a share of the whole PC, memory as a share of its RAM
const cpuTone = (v: number | null) => (v === null ? "" : v >= 50 ? "hot-bad" : v >= 15 ? "hot-warn" : "");
const memTone = (v: number | null, ram?: number) => (v === null || !ram ? "" : v / ram >= 0.2 ? "hot-bad" : v / ram >= 0.08 ? "hot-warn" : "");
const sum = (xs: (number | null)[]) => (xs.some((x) => x !== null) ? Math.round(xs.reduce<number>((a, x) => a + (x || 0), 0) * 10) / 10 : null);

/** One row per program (by process name, the way Task Manager groups apps): a program with several processes
 *  becomes a group with totals, its processes underneath. */
function groupRows(rows: PRow[]): GRow[] {
  const by = new Map<string, PRow[]>();
  rows.forEach((r) => { const k = r.name.toLowerCase(); by.set(k, [...(by.get(k) || []), r]); });
  return [...by.entries()].map(([k, rs]) => {
    if (rs.length === 1) return { ...rs[0], gkey: `p:${rs[0].pid}-${rs[0].started}` };
    const users = [...new Set(rs.map((r) => r.user))];
    const first = rs.find((r) => r.exe) || rs[0];
    return {
      ...first, gkey: `g:${k}`, kids: [...rs].sort((a, b) => (b.memory_mb || 0) - (a.memory_mb || 0)).map((r) => ({ ...r, gkey: `p:${r.pid}-${r.started}`, child: true })),
      cpu: sum(rs.map((r) => r.cpu)), memory_mb: sum(rs.map((r) => r.memory_mb)), threads: sum(rs.map((r) => r.threads)),
      user: users.length === 1 ? users[0] : "Several",
      services: [...new Set(rs.flatMap((r) => r.services))],
      connections: rs.reduce((a, r) => a + r.connections, 0), internet: rs.reduce((a, r) => a + r.internet, 0),
      listening: rs.reduce((a, r) => a + r.listening, 0),
      protected: rs.every((r) => r.protected) ? first.protected : "",
      started: Math.min(...rs.map((r) => r.started || Infinity)) || null,
    };
  });
}

/** Every process on this PC, Task Manager style, with the same End and Restart safeguards as Connections.
 *  A row opens a detail panel on the right; #/processes/<pid> opens one directly (Connections links here). */
export default function Processes({ arg }: { arg?: string }) {
  const { go, toast, runTool } = useApp();
  const [list, setList] = useState<PList | null>(null);
  const [err, setErr] = useState("");
  const [paused, setPaused] = useState(false);
  const [view, setView] = useState<View>(() => { const v = localStorage.getItem("nt-proc-view") || ""; return Object.prototype.hasOwnProperty.call(VIEWS, v) ? (v as View) : "network"; });
  const [grouped, setGrouped] = useState(() => localStorage.getItem("nt-proc-group") !== "0");
  useEffect(() => { localStorage.setItem("nt-proc-group", grouped ? "1" : "0"); }, [grouped]);
  const [sel, setSel] = useState<{ pid: number; started: number | null } | null>(null);
  const [act, setAct] = useState<{ pid: number; action: ProcAction } | null>(null);
  const [again, setAgain] = useState<Ended | null>(null);
  const [tick, setTick] = useState(0);
  const ended = useEnded();
  useEffect(() => { localStorage.setItem("nt-proc-view", view); }, [view]);

  useEffect(() => {
    if (paused) return;
    let alive = true;
    const load = () => api<PList>("/api/processes").then((d) => { if (alive) { setList(d); setErr(""); } }).catch((e) => alive && setErr(e.message));
    load();
    const t = setInterval(load, 3000);
    return () => { alive = false; clearInterval(t); };
  }, [paused, tick]);
  const refresh = () => setTick((x) => x + 1);

  // #/processes/<pid>: select that process once the list has it (from Connections, or a parent/child link)
  const wanted = useRef<number | null>(null);
  useEffect(() => { const n = Number(arg); wanted.current = arg && Number.isInteger(n) && n > 0 ? n : null; }, [arg]);
  useEffect(() => {
    if (!list || wanted.current === null) return;
    const r = list.rows.find((x) => x.pid === wanted.current);
    if (r) { setSel({ pid: r.pid, started: r.started }); if (!VIEWS[view](r)) setView("all"); }
    else toast(`Process ${wanted.current} is not running any more.`, "bad");
    wanted.current = null;
  }, [list]); // eslint-disable-line react-hooks/exhaustive-deps

  const rows = useMemo<GRow[]>(() => {
    const rs = (list?.rows || []).filter(VIEWS[view]);
    return grouped ? groupRows(rs) : rs.map((r) => ({ ...r, gkey: `p:${r.pid}-${r.started}` }));
  }, [list, view, grouped]);
  useProgIcons(rows.map((r) => r.exe)); // one request for the whole table's icons
  const ram = list?.stats.ram_mb;
  const current = sel && list ? list.rows.find((r) => r.pid === sel.pid && (sel.started === null || r.started === null || Math.abs(r.started - sel.started) < 1)) : undefined;
  const gone = !!sel && !!list && !current;
  // when the panel sits under the grid (narrow windows), bring it into view on a new selection
  const panel = useRef<HTMLElement>(null);
  const selKey = sel ? `${sel.pid}-${sel.started}` : "";
  useEffect(() => {
    if (selKey && innerWidth <= 1280) listTop.current = document.querySelector(".main")?.scrollTop || 0;
    if (selKey && innerWidth <= 1280) setTimeout(() => panel.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
  }, [selKey]);
  // the detail is a back step: Back button, Esc, Alt+Left, mouse Back and the "Processes" breadcrumb all return to the list
  const listTop = useRef(0);
  const closeDetail = () => {
    setSel(null);
    // narrow windows show the detail under the list: go back to where the list was
    if (innerWidth <= 1280) setTimeout(() => document.querySelector(".main")?.scrollTo({ top: listTop.current }), 0);
  };
  useBackLayer(!!sel, current?.name || (sel ? `PID ${sel.pid}` : ""), closeDetail);
  const backLabel = BACK_LABEL[view];

  const pick = (pid: number) => {
    const r = list?.rows.find((x) => x.pid === pid);
    if (!r) { toast(`Process ${pid} is not running any more.`, "bad"); return; }
    setSel({ pid: r.pid, started: r.started });
    if (!VIEWS[view](r)) setView("all");
  };
  const onActDone = (action: ProcAction) => (res: ProcResult) => {
    refresh(); ended.reload();
    if (res.new_pid) wanted.current = res.new_pid; // restarted, or started again from the End result
    else if (action === "terminate") setSel(null);
  };

  // a program group: open it, its connections, and the file actions (End and Restart stay per process)
  const groupMenu = (g: GRow): MenuEntry[] => [
    { icon: "connections", label: "Show its connections", disabled: !g.connections && !g.listening,
      onClick: () => go(`connections/${(g.kids || []).find((k) => k.connections || k.listening)?.pid ?? g.pid}`),
      title: g.connections || g.listening ? "Opens the busiest of its processes" : "It has no network connections" },
    { icon: "capture", label: "Capture its traffic", onClick: () => runTool("packet_capture", { process: g.name }, false) },
    "-",
    { icon: "folder", label: "Open file location", disabled: !g.exe, title: g.exe ? undefined : "Windows hides the path of this program",
      onClick: () => { post("/api/reveal", { path: g.exe }).catch((e) => toast(e.message, "bad")); } },
    { icon: "copy", label: "Copy program path", disabled: !g.exe, onClick: () => { navigator.clipboard.writeText(g.exe); toast("Copied the program path"); } },
    { icon: "copy", label: "Copy process IDs", onClick: () => { navigator.clipboard.writeText((g.kids || []).map((k) => k.pid).join(" ")); toast("Copied the process IDs"); } },
  ];
  const menu = (r: PRow): MenuEntry[] => [
    { icon: "info", label: "Details", onClick: () => setSel({ pid: r.pid, started: r.started }) },
    { icon: "connections", label: "Show its connections", disabled: !r.connections && !r.listening, onClick: () => go(`connections/${r.pid}`),
      title: r.connections || r.listening ? undefined : "It has no network connections" },
    { icon: "refresh", label: "Restart", disabled: !!r.protected, title: r.protected || undefined, onClick: () => setAct({ pid: r.pid, action: "restart" }) },
    { icon: "stop", label: ENDS(r), danger: true, disabled: !!r.protected, title: r.protected || undefined, onClick: () => setAct({ pid: r.pid, action: "terminate" }) },
    "-",
    { icon: "folder", label: "Open file location", disabled: !r.exe, title: r.exe ? undefined : "Windows hides the path of this process",
      onClick: () => { post("/api/reveal", { path: r.exe }).catch((e) => toast(e.message, "bad")); } },
    { icon: "copy", label: "Copy program path", disabled: !r.exe, onClick: () => { navigator.clipboard.writeText(r.exe); toast("Copied the program path"); } },
    { icon: "copy", label: "Copy command line", disabled: !r.cmdline, onClick: () => { navigator.clipboard.writeText(r.cmdline); toast("Copied the command line"); } },
  ];

  const cols: Col<GRow>[] = [
    { key: "name", label: "Name", value: (r) => r.name, render: (r) => {
      const sub = r.kids ? "" : r.child && !r.services.length ? role(r.cmdline) : r.services.length > 0 ? `${r.services.slice(0, 3).join(", ")}${r.services.length > 3 ? ` +${r.services.length - 3}` : ""}` : "";
      return (
        <span className="proc-name">
          <ProgIcon exe={r.exe} service={r.services.length > 0} />
          <span className="stack" style={{ minWidth: 0 }}>
            <b style={{ fontWeight: 600 }}>{r.name}{r.kids && <span className="count-pill" title={`${r.kids.length} processes`}>{r.kids.length}</span>}
              {r.protected && <span title={r.protected} style={{ marginLeft: 8, color: "var(--text3)" }}><Icon name="lock" size={12} /></span>}</b>
            {sub && <small className="ellipsis" title={r.services.join(", ")} style={{ maxWidth: 260 }}>{sub}</small>}
          </span>
          {r.kids
            ? <RowMenu label={`Actions for ${r.name} (${r.kids.length} processes)`} head={`${r.name} · ${r.kids.length} processes`} items={groupMenu(r)} />
            : <RowMenu label={`Actions for ${r.name} (PID ${r.pid})`} head={`${r.name} · PID ${r.pid}`} items={menu(r)} />}
        </span>);
    } },
    { key: "pid", label: "PID", num: true, value: (r) => (r.kids ? "" : r.pid), render: (r) => (r.kids ? <span className="muted">{r.kids.length} processes</span> : r.pid) },
    { key: "cpu", label: "CPU", num: true, value: (r) => r.cpu ?? "", render: (r) => (r.cpu === null ? <span className="muted">—</span> : <span className={cpuTone(r.cpu)}>{r.cpu.toFixed(1)}%</span>) },
    { key: "memory_mb", label: "Memory", num: true, value: (r) => r.memory_mb ?? "", render: (r) => (r.memory_mb === null ? <span className="muted">—</span> : <span className={memTone(r.memory_mb, ram)}>{mb(r.memory_mb)}</span>) },
    { key: "user", label: "User", render: (r) => (r.user === "Several" && r.kids ? <span className="muted">Several</span> : null) || r.user || <span className="muted" title="Windows hides this for other accounts and services unless NetworkTools runs as administrator">Hidden</span> },
    { key: "connections", label: "Network", value: (r) => netText(r), render: (r) => (netText(r)
      ? <button type="button" className="linkbtn" title="Show in Connections"
          onClick={(e) => { e.stopPropagation(); go(`connections/${(r.kids || []).find((k) => k.connections || k.listening)?.pid ?? r.pid}`); }}>{netText(r)}</button>
      : <span className="muted">—</span>) },
    { key: "started", label: "Started", hidden: true, value: (r) => (r.started ? new Date(r.started * 1000).toLocaleString() : "") },
    { key: "ppid", label: "Parent PID", num: true, hidden: true, value: (r) => (r.kids ? "" : r.ppid) },
    { key: "threads", label: "Threads", num: true, hidden: true },
    { key: "exe", label: "Path", mono: true, hidden: true, addr: false },
    { key: "cmdline", label: "Command line", mono: true, hidden: true, addr: false },
  ];

  const s = list?.stats;
  const count = (v: View) => (list ? list.rows.filter(VIEWS[v]).length : undefined);
  return (
    <div className="page">
      <PageHead title="Processes"
        sub={s ? `${s.total} running · ${s.services} hosting services · ${s.network} using the network · ${mb(s.memory_mb)} memory` : "Reading processes…"}
        tabs={<Tabs label="Show" reorderKey="processes" value={view} onChange={(v) => setView(v as View)} items={[
          { id: "all", label: "All processes", icon: "cpu", count: count("all") },
          { id: "mine", label: "Your account", icon: "devices", count: count("mine") },
          { id: "services", label: "Services", icon: "settings", count: count("services") },
          { id: "network", label: "Using the network", icon: "connections", count: count("network") }]} />}>
        <span className="muted" style={{ fontSize: "var(--fs-body)" }}>{paused ? "Paused" : list ? `Live · updated ${new Date(list.time * 1000).toLocaleTimeString()}` : "Live"}</span>
        <Btn icon={paused ? "play" : "stop"} onClick={() => setPaused(!paused)}>{paused ? "Resume" : "Pause"}</Btn>
      </PageHead>

      {list && !list.admin && (
        <div className="banner accent"><span className="grow">Running as a standard user. Windows hides the path, user and command line of processes
          that belong to other accounts and services, and refuses to end them. Start NetworkTools as administrator to see and manage all of them.</span></div>
      )}
      {err && <div className="banner bad"><span className="grow">{err}</span><Btn sm icon="refresh" onClick={refresh}>Retry</Btn></div>}

      {ended.items.length > 0 && (
        <section className="card">
          <div className="card-head"><h2>Recently ended</h2>
            <span className="muted" style={{ fontSize: "var(--fs-body)" }}>Ended from NetworkTools since it started. Start one again with the same command line.</span></div>
          <div className="ended-list">
            {ended.items.slice(0, 5).map((e) => (
              <div key={e.id} className="ended-item">
                <Tile icon={e.services.length ? "settings" : "cpu"} size={32} />
                <span style={{ flex: 1, minWidth: 0 }}>
                  <b style={{ fontWeight: 600 }}>{e.name}</b> <span className="muted">· was PID {e.pid} · ended {new Date(e.ended * 1000).toLocaleTimeString()}</span>
                  <small className="ellipsis mono muted" style={{ display: "block" }} title={e.steps.join("\n")}>{e.services.length ? `Services: ${e.services.join(", ")}` : e.command}</small>
                </span>
                <Btn sm icon="play" onClick={() => setAgain(e)}>Start again</Btn>
                <button type="button" className="iconbtn sm" aria-label={`Dismiss ${e.name}`} title="Dismiss"
                  onClick={() => del(`/api/processes/ended/${e.id}`).then(ended.reload).catch((x) => toast(x.message, "bad"))}>
                  <Icon name="x" size={16} /></button>
              </div>
            ))}
          </div>
        </section>
      )}

      <div className={`proc-layout ${sel ? "has-detail" : ""}`}>
        <DataGrid<GRow> id="processes" rows={rows} cols={cols} search pageSize={1000} noun={grouped ? ["program", "programs"] : ["process", "processes"]}
          empty={list ? "No processes in this view." : "Reading processes…"} rowKey={(r) => r.gkey ?? `p:${r.pid}-${r.started}`}
          subRows={grouped ? (r) => r.kids as GRow[] | undefined : undefined}
          forceOpen={(r) => !!current && !!r.kids?.some((k) => k.pid === current.pid)}
          toolbar={<Segmented value={grouped ? "group" : "flat"} onChange={(v) => setGrouped(v === "group")}
            items={[{ value: "group", label: "By program" }, { value: "flat", label: "Every process" }]} />}
          onRowClick={(r) => (sel?.pid === r.pid ? closeDetail() : setSel({ pid: r.pid, started: r.started }))}
          selected={(r) => !r.kids && r.pid === current?.pid} />
        {sel && (
          <aside className="proc-detail" aria-label="Process details" ref={panel}>
            <BackButton label={backLabel} onClick={closeDetail} />
            {gone ? (
              <section className="card">
                <div className="card-head"><h2>Process ended</h2><button className="iconbtn sm" aria-label="Close details" onClick={closeDetail}><Icon name="x" size={16} /></button></div>
                <div className="muted">PID {sel.pid} is no longer running.</div>
              </section>
            ) : current ? (
              <ProcPanel key={`${current.pid}-${current.started}`} r={current} onClose={closeDetail} onPick={pick}
                onAct={(action) => setAct({ pid: current.pid, action })} />
            ) : null}
          </aside>
        )}
      </div>

      {act && <ProcessActionDialog pid={act.pid} action={act.action} onClose={() => setAct(null)} onDone={onActDone(act.action)} />}
      {again && <StartAgainDialog item={again} onClose={() => setAgain(null)} onDone={(res) => { ended.reload(); refresh(); if (res.new_pid) wanted.current = res.new_pid; }} />}
    </div>
  );
}

function ProcPanel({ r, onClose, onPick, onAct }: { r: PRow; onClose: () => void; onPick: (pid: number) => void; onAct: (a: ProcAction) => void }) {
  const { go, runTool, toast } = useApp();
  const { info } = useProcess(r.pid);
  const blocked = info ? !info.can_act : !!r.protected;
  const why = info?.warnings[0] || r.protected;
  return (
    <>
      <section className="card">
        <div className="row" style={{ gap: 12, alignItems: "flex-start" }}>
          <ProgIcon exe={r.exe} size={32} box={40} service={r.services.length > 0} />
          <div style={{ minWidth: 0, flex: 1 }}>
            <div style={{ fontSize: "var(--fs-subtitle)", fontWeight: 600, overflowWrap: "anywhere" }}>{r.name}</div>
            <div className="muted" style={{ fontSize: "var(--fs-body)" }}>PID {r.pid}{r.started ? ` · started ${new Date(r.started * 1000).toLocaleString()}` : ""}</div>
          </div>
          <button className="iconbtn sm" aria-label="Close details" onClick={onClose}><Icon name="x" size={16} /></button>
        </div>
        <div className="row wrap" style={{ gap: 8, marginTop: 12 }}>
          {r.services.length > 0 && <Chip tone="accent">Windows service</Chip>}
          {info?.critical && <Chip tone="warn">Core Windows process</Chip>}
          {!info?.critical && (info?.core_services.length || 0) > 0 && <Chip tone="warn">Runs a core Windows service</Chip>}
          {info?.is_self && <Chip>NetworkTools engine</Chip>}
          {info?.needs_admin && <Chip tone="warn" icon="lock">Needs admin</Chip>}
          {r.internet > 0 && <Chip tone="warn" icon="globe">Talks to the internet</Chip>}
        </div>
        <div className="row wrap" style={{ gap: 8, marginTop: 16 }}>
          <Btn icon="refresh" disabled={!info?.can_restart} onClick={() => onAct("restart")}
            title={info ? (info.can_restart ? "End it and start it again" : why) : "Reading process…"}>Restart</Btn>
          <Btn kind="danger" icon="stop" disabled={!info || blocked} onClick={() => onAct("terminate")}
            title={info ? (blocked ? why : "End this process") : "Reading process…"}>{ENDS(r)}</Btn>
        </div>
        {info && blocked && why && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 12 }}>{why}</div>}
      </section>

      <section className="card">
        <div className="card-head"><h2>Network</h2>
          <Btn sm icon="connections" disabled={!r.connections && !r.listening} onClick={() => go(`connections/${r.pid}`)}>Show in Connections</Btn></div>
        <div className="muted">{netText(r) || "No network connections right now."}</div>
      </section>

      <section className="card">
        <div className="card-head"><h2>Process</h2></div>
        <ProcessDetails pid={r.pid} onPick={onPick} />
      </section>

      {r.exe && (
        <section className="card">
          <div className="card-head"><h2>Program file</h2><span className="muted" style={{ fontSize: "var(--fs-body)" }}>Signature, hash and reputation</span></div>
          <ProgramFile pid={r.pid} name={r.name} />
        </section>
      )}

      <section className="card">
        <div className="card-head"><h2>Next steps</h2></div>
        <div className="col" style={{ gap: 8, alignItems: "flex-start" }}>
          <Btn icon="capture" onClick={() => runTool("packet_capture", { process: r.name }, false)}>Capture its traffic</Btn>
          <Btn icon="shield" onClick={() => go("tools/persistence_check")}>Open Persistence check</Btn>
          {r.exe && <Btn kind="ghost" icon="copy" onClick={() => { navigator.clipboard.writeText(r.exe); toast("Copied the program path"); }}>Copy program path</Btn>}
        </div>
      </section>
    </>
  );
}
