import { useEffect, useState } from "react";
import { ago, api, clock, dedupeJobs, Device, Job, patch, post } from "../api";
import { Icon } from "../icons";
import { IslandMap } from "../islandmap";
import { SectionMap } from "../sectionmap";
import { ctxMenu, MenuEntry, MenuSpec } from "../menu";
import { forgetHost, pinHost, unpinHost, useQuick } from "../quick";
import { findGateway, LayoutToggle, MapLegend, NetworkMap } from "../netmap";
import { statusChip } from "../jobview";
import { Btn, Chip, deviceName, realName, Signal, Tile } from "../ui";
import { PanelColumn, PanelDef, useBoard } from "../panels";
import { ProgIcon } from "../progicon";
import { openPorts, webPort } from "./Devices";
import { DevicePanel, Finding, FindingList, FindingPanel, SEV_TONE, useOverview, Watching } from "./Overview";
import { Live, Progress, RunButton } from "../jobs";

/* Overview, "Console" design: the network's identity and health up top, then one console card with internet
 * health, the programs talking to the internet and the listening ports on the left, the island map in the middle and what needs a look,
 * Quick connect, the busiest apps and Wi-Fi neighbors (or the selected device) on the right. The person can reorder the panels and
 * move them between the two sides (panels.tsx). Below it, a timeline of what happened and the make-up of the network as a donut.
 * Native Windows app: same right-click menus as design A (devices, empty map, timeline runs); the health pill
 * and the KPI rail are left-click shortcuts. */

type V = NonNullable<ReturnType<typeof useOverview>>;

export default function OverviewB({ v }: { v: V }) {
  const { scanning, focus, setFocus, connectOpt, identify, o, risks, mon, prefs, setPrefs, selId, setSelId, target, pcIp, here, nearby, sel, jobs, lastScan, newHere,
    runDiscovery, act, connect, deviceMenu, canvasMenu, runMenu, toolName, moreMenu, attention, attentionCount, setup, byCat, go, runTool,
    findings, findingSel, pickFinding, findingMenu, reviewFinding, runDossier } = v;
  const [tab, setTab] = useState<"activity" | "risks">("activity");
  const net = (o.networks || []).find((n: any) => n.value === target);
  const gw = findGateway(here, target);
  const healthy = attention.length === 0;
  // Listening and Wi-Fi neighbors sit second on each side, so both show without scrolling on a typical window
  const board = useBoard("overview", { left: ["health", "listening", "talkers"], right: ["needs", "wifi", "quick", "apps"] });
  // picking a device on the map replaces an open finding in the right rail
  useEffect(() => { if (selId != null) pickFinding(null); }, [selId]); // eslint-disable-line react-hooks/exhaustive-deps
  const openFinding = (id: number | "all") => {
    pickFinding(id);
    requestAnimationFrame(() => document.querySelector(".ovb-rail")?.scrollIntoView({ block: "nearest", behavior: "smooth" }));
  };
  const finding = typeof findingSel === "number" ? findings.find((f) => f.id === findingSel)
    || (risks?.findings || []).find((f: Finding) => f.id === findingSel) : undefined;
  const findingDevice = finding ? here.find((d) => d.ip === finding.ip) : undefined;
  const mapH = useFillHeight([board.layout, board.closed, selId, findingSel, attention.length]);

  // timeline: new devices and tool runs, newest first
  const events: { ts: number; key: string; tone: string; icon: string; title: string; sub: string; job?: Job; device?: Device }[] = [
    ...here.filter((d) => d.is_new).map((d) => ({ ts: d.first_seen, key: `n${d.id}`, tone: "warn", icon: "plus", title: `${realName(d) || d.ip || deviceName(d)} joined`,
      sub: [realName(d) ? d.ip : null, d.vendor].filter(Boolean).join(" · ") || "New device", device: d })),
    ...dedupeJobs(jobs).map((j) => ({ ts: j.started, key: j.id, tone: j.status === "done" ? "ok" : j.status === "error" ? "bad" : "accent", icon: "play",
      title: `${toolName(j.tool)}${j.params?.network || j.params?.host || j.params?.target ? ` on ${j.params.network || j.params.host || j.params.target}` : ""}`,
      sub: j.summary || j.error || "Running…", job: j })),
  ].sort((a, b) => b.ts - a.ts).slice(0, 8);
  const needsBody = (
    <div id="ovb-needs">
      {healthy && <div className="ov-clear"><Tile icon="check" tone="ok" size={36} /><div><b>All clear</b><div className="muted">No new devices, alerts or serious findings.</div></div></div>}
      <div className="ovb-att">
        {attention.map((a) => (
          <button key={a.key} type="button" className={`ovb-att-row tone-${a.tone}`} onClick={() => (a.device ? setSelId(a.device.id) : a.finding ? openFinding(a.finding.id) : a.key === "fmore" ? openFinding("all") : a.act?.())}
            {...(a.device ? ctxMenu(() => deviceMenu(a.device!)) : a.finding ? ctxMenu(() => findingMenu(a.finding!)) : {})}>
            <span className={`ovb-att-bar ${a.tone}`} />
            <span className="grow" style={{ minWidth: 0 }}>
              <span className={`ov-att-t ${a.device && !realName(a.device) ? "mono" : ""}`} style={{ display: "block" }}>{a.t}</span>
              <span className="ov-att-s" style={{ display: "block" }}>{a.s}</span>
            </span>
            <Icon name="chev" size={13} />
          </button>
        ))}
      </div>
      {newHere.length > 0 && (
        <div style={{ marginTop: "var(--sp-2)" }}><Btn sm icon="shield" onClick={() => Promise.all(newHere.map((d) => patch(`/api/devices/${d.id}`, { owned: true }))).then(() => v.load())}>
          Mark all {newHere.length} new as known
        </Btn></div>
      )}
    </div>
  );
  const live = useLivePanels(board.closed);
  const panels: PanelDef[] = [
    ...leftPanels(live, go, runTool, pcIp),
    { id: "needs", title: "Needs a look", extra: attentionCount > 0 ? <Chip sm tone="warn">{attentionCount}</Chip> : null, body: needsBody, pad: "box",
      menu: findings.length ? [{ icon: "shield", label: `Show all ${findings.length} serious findings`, onClick: () => openFinding("all") }] : [] },
    { id: "quick", title: "Quick connect", extra: <a href="#/connect">Connect</a>, menu: [{ icon: "connect", label: "Open Connect", onClick: () => go("connect") }],
      body: <QuickConnect devices={here} menu={deviceMenu} go={go} act={act} />, pad: "box" },
    appsPanel(live.apps, here, go, runTool, setSelId, deviceMenu),
    wifiPanel(live.wifi, go),
  ];

  return (
    <div className="page ovb">
      <header className="ovb-head">
        <div className="ovb-id">
          <span className="ovb-id-icon"><Icon name="lan" size={20} /></span>
          <div style={{ minWidth: 0 }}>
            <div className="ovb-eyebrow">Overview · active network</div>
            <h1>{net?.label || (target ? "This network" : "All networks")}</h1>
            <div className="ovb-facts">
              {target && <span><b>Network</b><span className="mono">{target}</span></span>}
              <span><b>Devices</b><a href="#/devices">{here.length}{newHere.length ? ` (${newHere.length} new)` : ""}</a></span>
              {gw && <span><b>Gateway</b><span className="mono">{gw.ip}</span></span>}
              {pcIp && <span><b>This PC</b><span className="mono">{pcIp}</span></span>}
              <span><b>Last scan</b>{lastScan ? `${ago(lastScan.finished || lastScan.started)}${ago(lastScan.finished || lastScan.started) === "now" ? "" : " ago"}` : "never"}</span>
            </div>
          </div>
        </div>
        <div className="ovb-actions">
          <button type="button" className={`ovb-health ${healthy ? "ok" : "warn"}`} onClick={() => { if (healthy) return; setSelId(null); setFocus(null); requestAnimationFrame(() => document.getElementById("ovb-needs")?.scrollIntoView({ block: "nearest", behavior: "smooth" })); }}
            title={healthy ? "Nothing needs a look" : "See what needs a look on the right"}>
            <span className="ovb-health-dot" />{healthy ? "All clear" : `${attentionCount} need${attentionCount === 1 ? "s" : ""} a look`}
          </button>
          <button type="button" className="btn ghost icon-only" aria-label="More actions" title="More actions" onClick={(e) => moreMenu(e.currentTarget)}><Icon name="more" size={16} /></button>
          <ScanButton scanning={scanning} onClick={runDiscovery} />
        </div>
      </header>

      <section className="card ovb-console">
        <PanelColumn board={board} side="left" panels={panels} variant="sec" title="Left pane" />

        <div className="ovb-stage">
          <div className="ovb-stage-head">
            <div className="row wrap" role="group" aria-label="Show" style={{ gap: 8 }}>
              {([["all", "All"], ["mine", "Known"], ["new", "New"], ["unlabelled", "Not known yet"]] as const).map(([val, l]) => (
                <button key={val} type="button" aria-pressed={prefs.filter === val} className={`fchip sm ${prefs.filter === val ? "on" : ""}`} onClick={() => setPrefs({ filter: val })}>
                  {l}{val === "new" && newHere.length > 0 && <span className="seg-count">{newHere.length}</span>}
                </button>
              ))}
            </div>
            <LayoutToggle value={prefs.layout} onChange={(layout) => { setPrefs({ layout }); setFocus(null); }} />
          </div>
          {here.length === 0 ? (
            <div className="nm nm-empty">
              <div className="nm-empty-art"><Icon name="discover" size={28} /></div>
              <h3>No devices on {target || "this network"} yet</h3>
              <p className="muted">A discovery finds everything that answers on your network. It takes about a minute.</p>
              <ScanButton scanning={scanning} onClick={runDiscovery} />
            </div>
          ) : focus ? (
            <SectionMap cat={focus} devices={here} gateway={gw} prefs={prefs} selected={selId} onSelect={setSelId} onOpen={connect}
              onBack={() => { setFocus(null); setSelId(null); }} deviceMenu={deviceMenu} onConnectOpt={connectOpt} onIdentify={identify} />
          ) : prefs.layout !== "islands" ? (
            <NetworkMap devices={here} pcIp={pcIp} target={target} prefs={prefs} selected={selId} onSelect={setSelId}
              onOpen={connect} deviceMenu={deviceMenu} canvasMenu={canvasMenu} onMore={() => go("devices")} onFocus={(c) => { setFocus(c); setSelId(null); }} />
          ) : (
            <IslandMap height={mapH} devices={here} pcIp={pcIp} target={target} prefs={prefs} selected={selId} onSelect={setSelId}
              onOpen={connect} deviceMenu={deviceMenu} canvasMenu={canvasMenu} onMore={() => go("devices")} onFocus={(c) => { setFocus(c); setSelId(null); }} />
          )}
          <div className="ovb-nearby">
            <MapLegend />
            {nearby.length > 0 && <>
              <span className="ovb-nearby-sep" /><Icon name="broadcast" size={16} /><span className="muted">Nearby</span>
              {nearby.slice(0, 6).map((d) => (
                <button key={d.id} type="button" className="ov-pill" onClick={() => go(`devices/${encodeURIComponent(d.bt_address || d.bssid || deviceName(d))}`)} {...ctxMenu(() => deviceMenu(d))}>
                  <Icon name={d.mediums.includes("Wi-Fi") ? "wifi" : "bluetooth"} size={13} />{deviceName(d)}
                </button>
              ))}
              {nearby.length > 6 && <a href="#/devices" className="ov-pill more">+{nearby.length - 6}</a>}
            </>}
          </div>
        </div>

        <aside className={`ovb-rail ${sel || findingSel != null ? "" : "ovb-rail-panels"}`}>
          {finding && !sel ? (
            <FindingPanel f={finding} count={findings.length} onClose={() => pickFinding(null)} onAll={() => openFinding("all")} menu={findingMenu}
              onHost={findingDevice ? () => setSelId(findingDevice.id) : undefined}
              onOpenRun={finding.job_id ? () => go(`investigate/job:${finding.job_id}`) : undefined}
              onRerun={() => runDossier(finding.ip)} onReview={() => reviewFinding(finding, !finding.reviewed)} />
          ) : findingSel === "all" && !sel ? (
            <FindingList items={findings} onPick={(id) => openFinding(id)} onClose={() => pickFinding(null)} menu={findingMenu} />
          ) : sel ? (
            <DevicePanel inline d={sel} onClose={() => setSelId(null)} menu={deviceMenu}
              onConnect={() => connect(sel)} onConnectOpt={(op) => connectOpt(sel, op)} onDossier={() => sel.ip && go(`investigate/${encodeURIComponent(sel.ip)}`)}
              onScan={() => sel.ip && runTool("port_scan", { target: sel.ip })}
              onMine={() => act(() => patch(`/api/devices/${sel.id}`, { owned: !sel.owned }), sel.owned ? "No longer marked as known" : "Marked as known")} />
          ) : <PanelColumn board={board} side="right" panels={panels} variant="rail" title="Right rail" />}
        </aside>
      </section>

      <div className="ovb-lower">
        <section className="card">
          <div className="card-head">
            <div className="seg" role="tablist" aria-label="Show">
              <button role="tab" aria-selected={tab === "activity"} className={tab === "activity" ? "on" : ""} onClick={() => setTab("activity")}>Timeline</button>
              <button role="tab" aria-selected={tab === "risks"} className={tab === "risks" ? "on" : ""} onClick={() => setTab("risks")}>
                Risks{risks?.total ? <span className="seg-count">{risks.total}</span> : null}
              </button>
            </div>
            <a href={tab === "activity" ? "#/jobs" : "#/investigate"}>{tab === "activity" ? "Run history" : "Host dossier"}</a>
          </div>
          {tab === "activity" ? (
            events.length === 0 ? <div className="muted">Nothing yet. Scans, tool runs and new devices show here.</div> : (
              <ol className="ovb-timeline">
                {events.map((e) => (
                  <li key={e.key} {...(e.job ? ctxMenu(() => runMenu(e.job!)) : e.device ? ctxMenu(() => deviceMenu(e.device!)) : {})}>
                    <span className="ovb-tl-time mono">{clock(e.ts)}</span>
                    <span className={`ovb-tl-dot ${e.tone}`}><Icon name={e.icon} size={11} /></span>
                    <button type="button" className="ovb-tl-body" onClick={() => (e.job ? go(`jobs/${e.job.id}`) : e.device && setSelId(e.device.id))}>
                      <b>{e.title}</b><span className="muted">{e.sub}</span>
                    </button>
                    {e.job && statusChip(e.job.status)}
                  </li>
                ))}
              </ol>
            )
          ) : !risks ? <div className="muted">Loading…</div> : risks.total === 0 ? (
            <div className="ov-clear"><Tile icon={risks.hosts ? "check" : "investigate"} tone={risks.hosts ? "ok" : "neutral"} size={36} />
              <div><b>{risks.hosts ? "No open findings" : "No host dossiers yet"}</b><div className="muted">{risks.hosts ? `across ${risks.hosts} host${risks.hosts === 1 ? "" : "s"} checked in the last 30 days` : "Build one for any device and its risks show here."}</div></div></div>
          ) : risks.findings.map((f: any) => (
            <button key={`${f.ip}-${f.id}`} type="button" className="list-row ov-row" onClick={() => openFinding(f.id)} {...ctxMenu(() => findingMenu(f))}
              title="Show what was found, the evidence and the suggested fix">
              <span className={`sev-bar ${SEV_TONE[f.severity]}`} /><span className="grow ellipsis"><b style={{ fontWeight: 600 }}>{f.title}</b></span>
              <Chip tone={SEV_TONE[f.severity]} sm>{f.severity}</Chip><span className="mono muted ov-row-addr">{f.ip}</span>
            </button>
          ))}
        </section>

        <div className="ovb-stack">
        <section className="card">
          <div className="card-head"><h2>Make-up</h2><a href="#/devices">Devices</a></div>
          {byCat.length === 0 ? <div className="muted">Nothing discovered yet.</div> : (
            <div className="ovb-makeup">
              <Donut parts={byCat.map((c) => ({ v: c.n, color: c.color, label: c.label }))} total={here.length} />
              <div className="ov-legend">
                {byCat.map((c) => (
                  <div key={c.id} className="ov-legend-row"><span className="nm-swatch" style={{ background: c.color, borderRadius: "50%" }} /><span className="grow">{c.label}</span><b>{c.n}</b></div>
                ))}
              </div>
            </div>
          )}
        </section>

        <Watching go={go} mon={mon} />
        </div>
      </div>
      <SetupStrip items={setup} />
      <div style={{ height: 40 }} />
    </div>
  );
}

/** The island map's height: as tall as the taller side column's panels, so the map fills the console instead of
 *  leaving a gap under it (never below 480). Measures the panels' own content, not the stretched grid cells. */
function useFillHeight(deps: any[]): number {
  const [h, setH] = useState(480);
  useEffect(() => {
    const cols = Array.from(document.querySelectorAll<HTMLElement>(".ovb-console > .ovp-sec, .ovb-console > .ovb-rail"));
    const stage = document.querySelector<HTMLElement>(".ovb-console .ovb-stage");
    if (!cols.length || !stage) return;
    const measure = () => {
      const map = stage.querySelector<HTMLElement>(".nm");
      if (!map) return;
      const content = Math.max(...cols.map((c) => {
        const kids = Array.from(c.querySelectorAll<HTMLElement>(":scope > *, :scope > .ovp-col > *"));
        const top = c.getBoundingClientRect().top;
        return Math.max(0, ...kids.map((k) => k.getBoundingClientRect().bottom - top)) + (parseFloat(getComputedStyle(c).paddingBottom) || 0);
      }));
      // stage height without the map's own: the filter bar and the legend
      const chrome = Array.from(stage.children).filter((k) => k !== map).reduce((sum, k) => sum + k.getBoundingClientRect().height, 0);
      const next = Math.max(480, Math.round(content - chrome));
      setH((cur) => (Math.abs(cur - next) > 4 ? next : cur));
    };
    const ro = new ResizeObserver(() => requestAnimationFrame(measure));
    cols.forEach((c) => { ro.observe(c); c.querySelectorAll<HTMLElement>(".ovp, .ov-panel").forEach((k) => ro.observe(k)); });
    measure();
    return () => ro.disconnect();
  }, deps); // eslint-disable-line react-hooks/exhaustive-deps
  return h;
}

const health = { samples: [] as any[] };
const tone = (ms: number | null | undefined, ok: number, warn: number) => (ms == null ? "bad" : ms <= ok ? "ok" : ms <= warn ? "warn" : "bad");
const fmt = (ms: number | null | undefined) => (ms == null ? "No answer" : ms < 1 ? "<1 ms" : `${Math.round(ms)} ms`);

/** Polls one endpoint while the page is open and the window visible. Off when `on` is false (a collapsed panel). */
function usePoll(url: string, every: number, on = true, onData?: (r: any) => void): any {
  const [d, setD] = useState<any>(null);
  useEffect(() => {
    if (!on) return;
    let alive = true;
    const tick = () => api(url).then((r) => { if (!alive) return; onData?.(r); setD(r); }).catch(() => {});
    tick();
    const t = setInterval(() => { if (!document.hidden) tick(); }, every);
    return () => { alive = false; clearInterval(t); };
  }, [url, every, on]); // eslint-disable-line react-hooks/exhaustive-deps
  return d;
}

/** Live data behind the Overview panels. Busiest apps (it runs a Windows network trace) and Wi-Fi neighbors (it asks
 *  Windows to scan) stop asking while their panel is collapsed. */
function useLivePanels(closed: string[]) {
  const h = usePoll("/api/pulse/health", 15000, true, (r) => { health.samples = [...health.samples, r].slice(-24); });
  return {
    health: h || health.samples[health.samples.length - 1] || null,
    talkers: usePoll("/api/pulse/talkers", 10000),
    listening: usePoll("/api/pulse/listening", 15000, !closed.includes("listening")),
    apps: usePoll("/api/pulse/traffic", 5000, !closed.includes("apps")),
    wifi: usePoll("/api/pulse/wifi", 60000, !closed.includes("wifi")),
  };
}
type LiveData = ReturnType<typeof useLivePanels>;
type RunTool = (tool: string, params: Record<string, any>, autorun?: boolean) => void;

/** Bytes per second as bits, the way Windows Task Manager shows network speed. */
const rate = (bps: number) => {
  const b = bps * 8;
  return b >= 1e9 ? `${(b / 1e9).toFixed(1)} Gb/s` : b >= 1e6 ? `${(b / 1e6).toFixed(b >= 1e7 ? 0 : 1)} Mb/s` : b >= 1e3 ? `${Math.round(b / 1e3)} kb/s` : `${Math.round(b)} b/s`;
};
const progName = (p: string) => p.replace(/\.exe$/i, "");

/** Internet health, the programs talking to the internet, and the ports this PC listens on (left pane by default).
 *  Right-click a row for its menu. */
function leftPanels(live: LiveData, go: (p: string) => void, runTool: RunTool, pcIp: string | null | undefined): PanelDef[] {
  const h = live.health, t = live.talkers, l = live.listening;
  const series = (k: "gateway" | "internet" | "dns") => health.samples.map((x) => x[k]?.ms ?? null);
  const rows: { k: "gateway" | "internet" | "dns"; label: string; sub: string; ok: number; warn: number }[] = [
    { k: "gateway", label: "Gateway", sub: h?.gateway?.ip || "Not found", ok: 10, warn: 40 },
    { k: "internet", label: "Internet", sub: h?.internet?.host || "1.1.1.1", ok: 60, warn: 150 },
    { k: "dns", label: "DNS", sub: "Name lookups", ok: 80, warn: 300 },
  ];
  const online = h ? h.internet?.ms != null || !!h.public_ip : null;
  const max = Math.max(...(t?.talkers || []).map((x: any) => x.connections), 1);
  const talkerMenu = (x: any): MenuSpec => ({ label: `${x.process} options`, head: x.process, items: [
    { icon: "connections", label: "Show its connections", onClick: () => go(x.pids[0] ? `connections/${x.pids[0]}` : "connections") },
    { icon: "cpu", label: "Show in Processes", onClick: () => go(x.pids[0] ? `processes/${x.pids[0]}` : "processes") },
    { icon: "capture", label: "Capture its traffic", onClick: () => runTool("packet_capture", { process: x.process }, false) },
    "-",
    { icon: "copy", label: "Copy remote addresses", onClick: () => navigator.clipboard.writeText(x.top.join("\n")) },
  ] });
  const portMenu = (x: any): MenuSpec => ({ label: `Port ${x.port} options`, head: `${x.protocol} ${x.port}${x.name ? ` · ${x.name}` : ""}`, items: [
    { icon: "connections", label: "Show in Connections", onClick: () => go(x.pid ? `connections/listening/${x.pid}` : "connections/listening") },
    !!x.pid && { icon: "cpu", label: `Show ${progName(x.process)} in Processes`, onClick: () => go(`processes/${x.pid}`) },
    x.protocol === "TCP" && !!pcIp && { icon: "scan", label: "Test it with Port scanner", onClick: () => runTool("port_scan", { target: pcIp, profile: "custom", ports: String(x.port) }) },
    { icon: "shield", label: "Review firewall rules", onClick: () => go("tools/firewall_rules") },
    "-",
    { icon: "copy", label: "Copy port", onClick: () => navigator.clipboard.writeText(String(x.port)) },
  ] });
  return [
    { id: "health", title: "Internet health", pad: "flush",
      extra: <span className={`ovb-pulse-state ${online === null ? "" : online ? "ok" : "bad"}`} title="Checked every 15 s"><span className="ovb-health-dot" />{online === null ? "Checking…" : online ? "Online" : "Internet down"}</span>,
      menu: [{ icon: "pulse", label: "Ping the gateway", onClick: () => h?.gateway?.ip ? runTool("ping", { host: h.gateway.ip }) : go("tools/ping") },
        { icon: "search", label: "DNS lookup", onClick: () => go("tools/dns_lookup") }],
      body: <>
        {rows.map((r) => {
          const ms = h?.[r.k]?.ms;
          return (
            <button key={r.k} type="button" className="ovb-probe" onClick={() => go(r.k === "dns" ? "tools/dns_lookup" : "tools/ping")} title={`${r.label}: ${fmt(ms)}`}>
              <span className={`ovb-probe-dot ${h ? tone(ms, r.ok, r.warn) : ""}`} />
              <span className="ovb-probe-text"><b>{r.label}</b><span className="mono">{r.sub}</span></span>
              <span className="ovb-probe-val"><b className={h ? tone(ms, r.ok, r.warn) : ""}>{h ? fmt(ms) : "…"}</b><Spark values={series(r.k)} /></span>
            </button>
          );
        })}
        <div className="ovb-public">
          <span className="muted">Public address</span>
          {h?.public_ip ? (
            <button type="button" className="ovb-public-ip mono" title="Copy" onClick={() => navigator.clipboard.writeText(h.public_ip)}>{h.public_ip}<Icon name="copy" size={12} /></button>
          ) : <span className="muted">{h ? "Unknown" : "…"}</span>}
          {h?.isp && <span className="ovb-isp">{h.isp}</span>}
        </div>
      </> },
    { id: "talkers", title: "Talking to the internet", extra: <a href="#/connections">{t ? `${t.external} conn.` : "Connections"}</a>,
      menu: [{ icon: "connections", label: "Open Connections", onClick: () => go("connections") }],
      body: <>
        {t && t.talkers.length === 0 && <div className="ovp-note">Nothing right now.</div>}
        <div className="ovb-talkers">
          {(t?.talkers || []).slice(0, ROWS.talkers).map((x: any) => (
            <button key={x.process} type="button" className="ovb-talker" onClick={() => go(x.pids[0] ? `connections/${x.pids[0]}` : "connections")} {...ctxMenu(() => talkerMenu(x))}
              title={`${x.process}: ${x.connections} connection${x.connections === 1 ? "" : "s"} to ${x.hosts} host${x.hosts === 1 ? "" : "s"}`}>
              <span className="ovb-talker-row"><ProgIcon exe={x.exe} size={16} box={20} />
                <b className="ellipsis">{progName(x.process)}</b><Meter v={x.connections / max} /><span className="ovb-talker-n">{x.connections}</span></span>
              <span className="ovb-talker-to ellipsis">{x.owners.length ? x.owners.join(", ") : `${x.hosts} host${x.hosts === 1 ? "" : "s"}`}</span>
            </button>
          ))}
        </div>
        {t && !t.admin && <div className="ovp-note">Some programs show as Unknown without admin rights.</div>}
      </> },
    { id: "listening", title: "Listening on this PC",
      extra: <a href="#/connections/listening" title="Ports open to other devices, of all listening ports">{l ? `${l.exposed} of ${l.total}` : "Connections"}</a>,
      menu: [{ icon: "connections", label: "Open Listening in Connections", onClick: () => go("connections/listening") },
        { icon: "shield", label: "Review firewall rules", onClick: () => go("tools/firewall_rules") },
        { icon: "broadcast", label: "Open Port listener", onClick: () => go("tools/port_listener") }],
      body: <>
        {l && l.top.length === 0 && <div className="ovp-note">Nothing is listening.</div>}
        <div className="ovb-talkers ovp-compact">
          {(l?.top || []).slice(0, ROWS.listening).map((x: any) => (
            <button key={`${x.protocol}${x.port}`} type="button" className="ovb-talker" onClick={() => go(x.pid ? `connections/listening/${x.pid}` : "connections/listening")}
              {...ctxMenu(() => portMenu(x))}
              title={`${x.protocol} ${x.port}${x.name ? ` (${x.name})` : ""}, ${x.process}, bound to ${x.bound.join(", ")}.${x.exposed ? " Other devices can try to connect; Windows Firewall may still block it." : " Only this PC can connect."}`}>
              <span className="ovb-talker-row">
                <span className="ovp-port mono">{x.port}</span>
                <b className="ellipsis">{x.name || progName(x.process)}{x.name && <span className="ovp-sub"> {progName(x.process)}</span>}</b>
                {x.exposed ? <span className="ovp-flag warn">Network</span> : <span className="ovp-flag">Local</span>}
              </span>
            </button>
          ))}
        </div>
      </> },
  ];
}

/** Programs on this PC moving the most data right now, LAN and internet, from the Windows network trace (needs admin);
 *  without admin, ranked by open connections and labeled that way. */
function appsPanel(t: any, devices: Device[], go: (p: string) => void, runTool: RunTool, setSelId: (id: number | null) => void, deviceMenu: (d: Device) => MenuSpec): PanelDef {
  const bytes = t?.mode === "bytes";
  const val = (a: any) => (bytes ? a.tx_bps + a.rx_bps : a.connections);
  const apps: any[] = t?.apps || [];
  const max = Math.max(1, ...apps.map(val));
  const byIp = new Map(devices.filter((d) => d.ip).map((d) => [d.ip!, d]));
  const where = (x: any) => (x.scope === "lan" ? (byIp.get(x.ip) ? realName(byIp.get(x.ip)!) || x.ip : x.ip) : x.owner || x.ip);
  const scopeWord = (a: any) => {
    const lan = bytes ? a.lan_bps : a.lan, net = bytes ? a.internet_bps : a.internet;
    return lan && net ? "LAN + internet" : lan ? "LAN" : "Internet";
  };
  const menu = (a: any): MenuSpec => {
    const dev = a.top.map((x: any) => (x.scope === "lan" ? byIp.get(x.ip) : undefined)).find(Boolean) as Device | undefined;
    return { label: `${a.process} options`, head: a.process, items: [
      { icon: "connections", label: "Show its connections", onClick: () => go(a.pids[0] ? `connections/${a.pids[0]}` : "connections") },
      { icon: "cpu", label: "Show in Processes", onClick: () => go(a.pids[0] ? `processes/${a.pids[0]}` : "processes") },
      { icon: "capture", label: "Capture this app's traffic", onClick: () => runTool("packet_capture", { process: a.process }, false) },
      dev && { icon: "devices", label: `Select ${deviceName(dev)} on the map`, onClick: () => setSelId(dev.id) },
      "-",
      { icon: "copy", label: "Copy remote addresses", onClick: () => navigator.clipboard.writeText(a.top.map((x: any) => x.ip).join("\n")) },
    ] };
  };
  const hostMenu = (x: any): MenuSpec | null => {
    const d = x.scope === "lan" ? byIp.get(x.ip) : undefined;
    return d ? deviceMenu(d) : null;
  };
  return {
    id: "apps", title: "Busiest apps",
    extra: bytes
      ? <a href="#/connections" className="ovp-rate" title={`Whole PC, last ${t.window} s. Opens Connections.`}><span aria-label="down">↓</span>{rate(t.rx_bps)} <span aria-label="up">↑</span>{rate(t.tx_bps)}</a>
      : <a href="#/connections">Connections</a>,
    menu: [{ icon: "connections", label: "Open Connections", onClick: () => go("connections") },
      { icon: "capture", label: "Open Packet capture", onClick: () => go("tools/packet_capture") }],
    body: <>
      {!t && <div className="ovp-note">Measuring…</div>}
      {t && apps.length === 0 && <div className="ovp-note">{bytes && t.warming ? "Measuring…" : "Quiet right now."}</div>}
      <div className="ovb-talkers">
        {apps.slice(0, ROWS.apps).map((a) => {
          const top = a.top[0];
          return (
            <button key={a.process} type="button" className="ovb-talker" onClick={() => go(a.pids[0] ? `connections/${a.pids[0]}` : "connections")} {...ctxMenu(() => menu(a))}
              title={bytes ? `${a.process}: ${rate(a.rx_bps)} down, ${rate(a.tx_bps)} up (last ${t.window} s)` : `${a.process}: ${a.connections} open connection${a.connections === 1 ? "" : "s"}`}>
              <span className="ovb-talker-row"><ProgIcon exe={a.exe} size={16} box={20} />
                <b className="ellipsis">{progName(a.process)}</b><Meter v={val(a) / max} /><span className="ovb-talker-n">{bytes ? rate(val(a)) : `${a.connections} conn.`}</span></span>
              <span className="ovb-talker-to ellipsis">{scopeWord(a)}{top && <> · <span {...(hostMenu(top) ? ctxMenu(() => hostMenu(top)) : {})}>{where(top)}</span></>}{a.top.length > 1 ? ` +${a.top.length - 1}` : ""}</span>
            </button>
          );
        })}
      </div>
      {t && !bytes && <div className="ovp-note">{t.reason === "admin"
        ? "Ranked by open connections. Run NetworkTools as administrator to measure each app's bandwidth."
        : `Ranked by open connections. ${t.reason || ""}`}</div>}
      {bytes && <div className="ovp-note">This PC's own traffic, TCP and UDP. Other devices' traffic isn't visible from here.</div>}
    </>,
  } as PanelDef;
}

/** The strongest Wi-Fi networks nearby and how crowded their channels are, from the last Windows scan (every minute). */
function wifiPanel(w: any, go: (p: string) => void): PanelDef {
  const c = w?.connected;
  const menu = (n: any): MenuSpec => ({ label: `${n.ssid || "Hidden network"} options`, head: n.ssid || "Hidden network", items: [
    { icon: "wifi", label: "Open Wi-Fi analyzer", onClick: () => go("tools/wifi_analyzer") },
    { icon: "wifi", label: "Open Wi-Fi scanner", onClick: () => go("tools/wifi_scan") },
    "-",
    !!n.ssid && { icon: "copy", label: "Copy network name", onClick: () => navigator.clipboard.writeText(n.ssid) },
    { icon: "copy", label: "Copy BSSID", onClick: () => navigator.clipboard.writeText(n.bssid) },
  ] });
  const crowd = (same: number, near: number) => (same || near ? [same ? `${same} on channel` : "", near ? `${near} overlapping` : ""].filter(Boolean).join(", ") : "channel to itself");
  return {
    id: "wifi", title: "Wi-Fi neighbors", extra: <a href="#/tools/wifi_analyzer">{w?.available ? `${w.networks_total} nearby` : "Analyze"}</a>,
    menu: [{ icon: "wifi", label: "Open Wi-Fi analyzer", onClick: () => go("tools/wifi_analyzer") }],
    body: <>
      {!w && <div className="ovp-note">Scanning…</div>}
      {w && !w.available && <div className="ovp-note">{w.reason}</div>}
      {c && (
        <div className="ovp-wifi-mine">
          Your channel <b>{c.channel}</b> <span className="muted">({c.band})</span>: {crowd(c.same_channel, c.overlapping)}.
          {c.quietest && c.quietest !== c.channel ? <> Quietest: <b>{c.quietest}</b>.</> : null}
        </div>
      )}
      <div className="ovb-talkers ovp-compact">
        {(w?.top || []).slice(0, ROWS.wifi).map((n: any) => (
          <button key={n.bssid} type="button" className="ovb-talker" onClick={() => go("tools/wifi_analyzer")} {...ctxMenu(() => menu(n))}
            title={`${n.ssid || "Hidden network"}: ${n.signal ?? "?"}% on channel ${n.channel} (${n.band}), ${n.auth}. ${n.aps} access point${n.aps === 1 ? "" : "s"}; ${crowd(n.same_channel, n.overlapping)}.`}>
            <span className="ovb-talker-row">
              <b className={`ellipsis ${n.ssid ? "" : "muted"}`}>{n.ssid || "Hidden network"}</b>
              {n.mine && <span className="ovp-flag ok">Yours</span>}
              {n.flag && <span className={`ovp-flag ${n.flag_level === "bad" ? "bad" : "warn"}`}>{n.flag}</span>}
              <span className={`ovp-ch ${n.same_channel + n.overlapping >= 2 ? "busy" : ""}`} title={n.same_channel + n.overlapping >= 2 ? `Busy channel: ${n.same_channel + n.overlapping} others` : undefined}>Ch {n.channel}</span>
              <Signal value={n.signal} unit="pct" />
            </span>
          </button>
        ))}
      </div>
    </>,
  } as PanelDef;
}

/** How many rows each panel shows, so the panels fit beside the map without scrolling. The header link opens the full list. */
const ROWS = { talkers: 4, listening: 5, apps: 4, wifi: 4 };

/** A short bar, the row's share of the busiest one. */
function Meter({ v }: { v: number }) {
  return <span className="ovp-meter" aria-hidden="true"><span style={{ width: `${Math.max(4, Math.min(1, v) * 100)}%` }} /></span>;
}

/** A tiny line of the last checks; gaps where there was no answer. */
function Spark({ values }: { values: (number | null)[] }) {
  const v = values.slice(-24);
  if (v.length < 2) return <svg className="ovb-spark" viewBox="0 0 64 18" />;
  const nums = v.filter((x): x is number => x != null);
  const hi = Math.max(1, ...nums), lo = Math.min(...nums, hi);
  const x = (i: number) => (i / (v.length - 1)) * 64;
  const y = (n: number) => 16 - ((n - lo) / Math.max(1, hi - lo)) * 14;
  let d = "", pen = false;
  v.forEach((n, i) => { if (n == null) { pen = false; return; } d += `${pen ? "L" : "M"}${x(i).toFixed(1)},${y(n).toFixed(1)} `; pen = true; });
  return <svg className="ovb-spark" viewBox="0 0 64 18" preserveAspectRatio="none" aria-hidden="true"><path d={d} /></svg>;
}

/** Right pane, under what needs a look: pinned hosts first, then the hosts you connected to most recently, six in all, no
 * duplicates. Right-click a row for the device menu plus pin, unpin and remove from recent. */
const when = (ts: number) => { const a = ago(ts); return a === "now" ? "just now" : /(min|h)$/.test(a) ? `${a} ago` : new Date(ts * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" }); };
const KIND_LABEL: Record<string, string> = { ssh: "SSH", web: "Web", rdp: "RDP", smb: "Files", telnet: "Telnet" };
function QuickConnect({ devices, menu, go, act }: { devices: Device[]; menu: (d: Device) => MenuSpec; go: (p: string) => void; act: (fn: () => Promise<any>, ok: string) => void }) {
  const q = useQuick();
  const byIp = new Map(devices.filter((d) => d.ip).map((d) => [d.ip!.toLowerCase(), d]));
  const rowMenu = (host: string, pinned: boolean, d?: Device): MenuSpec => {
    const extra: MenuEntry[] = [
      pinned ? { icon: "pin", label: "Unpin", onClick: () => act(() => unpinHost(host), "Unpinned") }
        : { icon: "pin", label: "Pin to Quick connect", onClick: () => act(() => pinHost(host), "Pinned") },
      { icon: "x", label: "Remove from recent", onClick: () => act(() => forgetHost(host), "Removed from recent") },
    ];
    if (d) { const m = menu(d); return { ...m, items: [...extra, "-", ...m.items] }; }
    return { label: `Actions for ${host}`, head: host, width: 240, items: [
      { icon: "connect", label: "Connect", onClick: () => go(`connect/${encodeURIComponent(host)}`) },
      { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(host)}`) }, "-", ...extra] };
  };
  return (
    <div className="ovb-qc">
      {q.slots.length === 0 && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Hosts you connect to show here. Right-click any device and choose Pin to Quick connect to keep it here.</div>}
      {q.slots.map(({ host, pinned, last }) => {
        const d = byIp.get(host);
        const ports = d ? openPorts(d).map((p) => p.port) : [];
        const web = d ? webPort(d) : null;
        const kind = last?.kind || (ports.includes(22) ? "ssh" : "");
        const name = d ? realName(d) : "";
        const reopenWeb = kind === "web" && last ? { port: last.port || 443, scheme: last.port === 80 ? "http" : "https" } : null;
        const webTarget = web || reopenWeb;
        return (
          <div key={host} className="ovb-qc-row" {...ctxMenu(() => rowMenu(host, pinned, d))}>
            {pinned ? <span className="ovb-qc-pin" title="Pinned"><Icon name="pin" size={13} /></span> : <span className="ovb-qc-pin muted" title={last ? `Connected ${ago(last.ts)} ago` : ""}><Icon name="history" size={13} /></span>}
            <span className="grow" style={{ minWidth: 0 }}>
              <b className="ellipsis" style={{ display: "block" }}>{name || host}</b>
              <span className="muted ellipsis" style={{ display: "block", fontSize: "var(--fs-caption)" }}>{name && <span className="mono">{host} · </span>}{last ? `${KIND_LABEL[last.kind] || last.kind} ${when(last.ts)}` : "Pinned"}</span>
            </span>
            {webTarget && <button type="button" className="ovb-qc-btn" title={`Open ${webTarget.scheme}://${host}:${webTarget.port}`}
              onClick={() => act(() => post("/api/connect", { kind: "web", host, port: webTarget.port, scheme: webTarget.scheme }), "Opened the web UI in your browser")}>Web</button>}
            {kind !== "web" && <button type="button" className="ovb-qc-btn" title="Open in Connect" onClick={() => go(`connect/${encodeURIComponent(host)}`)}>{KIND_LABEL[kind] || "Connect"}</button>}
          </div>
        );
      })}
    </div>
  );
}

/** Scan network, or while a scan runs: the phase and how far it got, filling the button left to right.
 * Clicking a running scan opens it in Run history; right-click has Cancel. */
function ScanButton({ scanning, onClick }: { scanning: Live | undefined; onClick: () => Promise<any> | void }) {
  return <RunButton live={scanning} run={onClick} icon="refresh" label="Scan network" name="Network scan" phase={scanPhase} />;
}
// the ping sweep reports progress; the name lookup after it doesn't, so it reads "Finding names" without a number
const scanPhase = (p: Progress | null) => {
  const ident = /identif/i.test(p?.text || "");
  const naming = !ident && !!p && p.total > 0 && p.done >= p.total;
  return { text: ident ? "Identifying" : naming ? "Finding names" : "Scanning", pct: !naming };
};

/** Optional setup steps, at the bottom of the page. Each can be skipped, or all hidden; the choice is remembered. */
function SetupStrip({ items }: { items: { id: string; text: string; sub: string; act: () => void }[] }) {
  const [skipped, setSkipped] = useState<string[]>(() => { try { return JSON.parse(localStorage.getItem("nt-setup-skip") || "[]"); } catch { return []; } });
  const save = (v: string[]) => { setSkipped(v); localStorage.setItem("nt-setup-skip", JSON.stringify(v)); };
  const left = items.filter((i) => !skipped.includes(i.id));
  if (!left.length) return null;
  return (
    <section className="ovb-setup" aria-label="Optional setup">
      <div className="ovb-setup-title"><b>Optional setup</b><span className="muted">{left.length} step{left.length === 1 ? "" : "s"} left</span></div>
      <div className="ovb-setup-items">
        {left.map((i) => (
          <div key={i.id} className="ovb-setup-item">
            <button type="button" className="ovb-setup-go" onClick={i.act}><b>{i.text}</b><span className="muted">{i.sub}</span></button>
            <button type="button" className="iconbtn sm" aria-label={`Skip: ${i.text}`} title="Skip, don't show again" onClick={() => save([...skipped, i.id])}><Icon name="x" size={13} /></button>
          </div>
        ))}
      </div>
      <button type="button" className="linkbtn" onClick={() => save([...skipped, ...left.map((i) => i.id)])}>Hide all</button>
    </section>
  );
}

/** A ring chart of the device types, total in the middle. */
function Donut({ parts, total }: { parts: { v: number; color: string; label: string }[]; total: number }) {
  const r = 52, c = 2 * Math.PI * r, gap = parts.length > 1 ? 3 : 0;
  let off = 0;
  return (
    <svg className="ovb-donut" viewBox="0 0 140 140" role="img" aria-label={parts.map((p) => `${p.label} ${p.v}`).join(", ")}>
      <circle cx="70" cy="70" r={r} fill="none" stroke="var(--raised)" strokeWidth="14" />
      {parts.map((p) => {
        const len = (p.v / Math.max(1, total)) * c;
        const el = <circle key={p.label} cx="70" cy="70" r={r} fill="none" stroke={p.color} strokeWidth="14"
          strokeDasharray={`${Math.max(0, len - gap)} ${c}`} strokeDashoffset={-off} transform="rotate(-90 70 70)"><title>{`${p.label}: ${p.v}`}</title></circle>;
        off += len;
        return el;
      })}
      <text x="70" y="68" textAnchor="middle" className="ovb-donut-n">{total}</text>
      <text x="70" y="88" textAnchor="middle" className="ovb-donut-l">devices</text>
    </svg>
  );
}
