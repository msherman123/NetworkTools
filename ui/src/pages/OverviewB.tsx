import { useEffect, useState } from "react";
import { ago, api, clock, dedupeJobs, Device, Job, patch, post } from "../api";
import { Icon } from "../icons";
import { IslandMap } from "../islandmap";
import { SectionMap } from "../sectionmap";
import { ctxMenu, MenuEntry, MenuSpec } from "../menu";
import { forgetHost, pinHost, unpinHost, useQuick } from "../quick";
import { findGateway, LayoutToggle, MapLegend, NetworkMap } from "../netmap";
import { statusChip } from "../jobview";
import { Btn, Chip, deviceName, realName, Tile } from "../ui";
import { openPorts, webPort } from "./Devices";
import { DevicePanel, SEV_TONE, useOverview, Watching } from "./Overview";

/* Overview, "Console" design: the network's identity and health up top, then one console card with internet
 * health and the programs talking to the internet on the left, the island map in the middle and what needs a look (or the selected device) on the
 * right. Below it, a timeline of what happened and the make-up of the network as a donut.
 * Native Windows app: same right-click menus as design A (devices, empty map, timeline runs); the health pill
 * and the KPI rail are left-click shortcuts. */

type V = NonNullable<ReturnType<typeof useOverview>>;

export default function OverviewB({ v }: { v: V }) {
  const { scanning, focus, setFocus, connectOpt, identify, o, risks, mon, prefs, setPrefs, selId, setSelId, target, pcIp, here, nearby, sel, jobs, lastScan, newHere,
    runDiscovery, act, connect, deviceMenu, canvasMenu, runMenu, toolName, moreMenu, attention, setup, byCat, go, runTool } = v;
  const [tab, setTab] = useState<"activity" | "risks">("activity");
  const net = (o.networks || []).find((n: any) => n.value === target);
  const gw = findGateway(here, target);
  const healthy = attention.length === 0;

  // timeline: new devices and tool runs, newest first
  const events: { ts: number; key: string; tone: string; icon: string; title: string; sub: string; job?: Job; device?: Device }[] = [
    ...here.filter((d) => d.is_new).map((d) => ({ ts: d.first_seen, key: `n${d.id}`, tone: "warn", icon: "plus", title: `${realName(d) || d.ip || deviceName(d)} joined`,
      sub: [realName(d) ? d.ip : null, d.vendor].filter(Boolean).join(" · ") || "New device", device: d })),
    ...dedupeJobs(jobs).map((j) => ({ ts: j.started, key: j.id, tone: j.status === "done" ? "ok" : j.status === "error" ? "bad" : "accent", icon: "play",
      title: `${toolName(j.tool)}${j.params?.network || j.params?.host || j.params?.target ? ` on ${j.params.network || j.params.host || j.params.target}` : ""}`,
      sub: j.summary || j.error || "Running…", job: j })),
  ].sort((a, b) => b.ts - a.ts).slice(0, 8);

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
          <button type="button" className={`ovb-health ${healthy ? "ok" : "warn"}`} onClick={() => (healthy ? undefined : go("devices"))}
            title={healthy ? "Nothing needs a look" : "See what needs a look on the right"}>
            <span className="ovb-health-dot" />{healthy ? "All clear" : `${attention.length} need${attention.length === 1 ? "s" : ""} a look`}
          </button>
          <button type="button" className="btn ghost icon-only" aria-label="More actions" title="More actions" onClick={(e) => moreMenu(e.currentTarget)}><Icon name="more" size={16} /></button>
          <ScanButton scanning={scanning} onClick={runDiscovery} />
        </div>
      </header>

      <section className="card ovb-console">
        <PulseRail go={go} />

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
            <IslandMap devices={here} pcIp={pcIp} target={target} prefs={prefs} selected={selId} onSelect={setSelId}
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

        <aside className="ovb-rail">
          {sel ? (
            <DevicePanel inline d={sel} onClose={() => setSelId(null)} menu={deviceMenu}
              onConnect={() => connect(sel)} onConnectOpt={(op) => connectOpt(sel, op)} onDossier={() => sel.ip && go(`investigate/${encodeURIComponent(sel.ip)}`)}
              onScan={() => sel.ip && runTool("port_scan", { target: sel.ip })}
              onMine={() => act(() => patch(`/api/devices/${sel.id}`, { owned: !sel.owned }), sel.owned ? "No longer marked as known" : "Marked as known")} />
          ) : (
            <>
              <div className="ovb-rail-head"><h2>Needs a look</h2>{attention.length > 0 && <Chip sm tone="warn">{attention.length}</Chip>}</div>
              {healthy && <div className="ov-clear"><Tile icon="check" tone="ok" size={36} /><div><b>All clear</b><div className="muted">No new devices, alerts or serious findings.</div></div></div>}
              <div className="ovb-att">
                {attention.map((a) => (
                  <button key={a.key} type="button" className={`ovb-att-row tone-${a.tone}`} onClick={() => (a.device ? setSelId(a.device.id) : a.act?.())}
                    {...(a.device ? ctxMenu(() => deviceMenu(a.device!)) : {})}>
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
                <Btn sm icon="shield" onClick={() => Promise.all(newHere.map((d) => patch(`/api/devices/${d.id}`, { owned: true }))).then(() => v.load())}>
                  Mark all {newHere.length} new as known
                </Btn>
              )}
              <QuickConnect devices={here} menu={deviceMenu} go={go} act={act} />
            </>
          )}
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
              <div><b>{risks.hosts ? "No findings" : "No host dossiers yet"}</b><div className="muted">{risks.hosts ? `across ${risks.hosts} host${risks.hosts === 1 ? "" : "s"} checked in the last 30 days` : "Build one for any device and its risks show here."}</div></div></div>
          ) : risks.findings.map((f: any) => (
            <button key={`${f.ip}-${f.id}`} type="button" className="list-row ov-row" onClick={() => go(`investigate/${encodeURIComponent(f.ip)}`)}>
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

const health = { samples: [] as any[] };
const tone = (ms: number | null | undefined, ok: number, warn: number) => (ms == null ? "bad" : ms <= ok ? "ok" : ms <= warn ? "warn" : "bad");
const fmt = (ms: number | null | undefined) => (ms == null ? "No answer" : ms < 1 ? "<1 ms" : `${Math.round(ms)} ms`);

/** Left pane: is the gateway, the internet and DNS answering and how fast (checked every 15 s), the public address,
 *  and the programs talking to the internet right now. Right-click a program for its menu. */
function PulseRail({ go }: { go: (p: string) => void }) {
  const [h, setH] = useState<any>(health.samples[health.samples.length - 1] || null);
  const [t, setT] = useState<any>(null);
  useEffect(() => {
    let alive = true;
    const tickH = () => api("/api/pulse/health").then((r) => { if (!alive) return; health.samples = [...health.samples, r].slice(-24); setH(r); }).catch(() => {});
    const tickT = () => api("/api/pulse/talkers").then((r) => alive && setT(r)).catch(() => {});
    tickH(); tickT();
    const a = setInterval(() => { if (!document.hidden) tickH(); }, 15000);
    const b = setInterval(() => { if (!document.hidden) tickT(); }, 10000);
    return () => { alive = false; clearInterval(a); clearInterval(b); };
  }, []);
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
    { icon: "cpu", label: "Show in Processes", onClick: () => go("processes") },
    "-",
    { icon: "copy", label: "Copy remote addresses", onClick: () => navigator.clipboard.writeText(x.top.join("\n")) },
  ] });
  return (
    <nav className="ovb-pulse" aria-label="Internet health and traffic">
      <div className="ovb-pulse-head">
        <span className={`ovb-pulse-state ${online === null ? "" : online ? "ok" : "bad"}`}><span className="ovb-health-dot" />{online === null ? "Checking…" : online ? "Online" : "Internet down"}</span>
        <span className="muted">every 15 s</span>
      </div>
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
      <div className="ovb-pulse-sec">
        <span>Talking to the internet</span>
        <a href="#/connections">{t ? `${t.external} conn.` : ""}</a>
      </div>
      {t && t.talkers.length === 0 && <div className="muted" style={{ padding: "4px 20px 16px", fontSize: "var(--fs-caption)" }}>Nothing right now.</div>}
      <div className="ovb-talkers">
        {(t?.talkers || []).map((x: any) => (
          <button key={x.process} type="button" className="ovb-talker" onClick={() => go(x.pids[0] ? `connections/${x.pids[0]}` : "connections")} {...ctxMenu(() => talkerMenu(x))}
            title={`${x.process}: ${x.connections} connection${x.connections === 1 ? "" : "s"} to ${x.hosts} host${x.hosts === 1 ? "" : "s"}`}>
            <span className="ovb-talker-row"><span className="ovb-talker-icon">{x.process.replace(/\.exe$/i, "").slice(0, 1).toUpperCase()}</span>
              <b className="ellipsis">{x.process.replace(/\.exe$/i, "")}</b><span className="ovb-talker-n">{x.connections}</span></span>
            <span className="ovb-talker-bar"><span style={{ width: `${(x.connections / max) * 100}%` }} /></span>
            <span className="ovb-talker-to ellipsis">{x.owners.length ? x.owners.join(", ") : `${x.hosts} host${x.hosts === 1 ? "" : "s"}`}</span>
          </button>
        ))}
      </div>
      {t && !t.admin && <div className="ovb-pulse-note">Some programs show as Unknown without admin rights.</div>}
    </nav>
  );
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
      <div className="ovb-rail-head" style={{ marginTop: 8 }}><h2>Quick connect</h2><a href="#/connect" style={{ fontSize: "var(--fs-body)" }}>Connect</a></div>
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

/** Scan network, or while a scan runs: a spinning icon, the phase and how far it got, filling the button left to right.
 * Clicking a running scan opens it in Run history. */
function ScanButton({ scanning, onClick }: { scanning: { done: number; total: number; text: string } | null; onClick: () => void }) {
  if (!scanning) return <Btn kind="primary" icon="refresh" onClick={onClick}>Scan network</Btn>;
  const pct = scanning.total ? Math.round((scanning.done / scanning.total) * 100) : 0;
  const ident = /identif/i.test(scanning.text);
  // the ping sweep reports progress; the name lookup after it doesn't, so it reads "Finding names" without a number
  const naming = !ident && scanning.total > 0 && scanning.done >= scanning.total;
  const phase = ident ? "Identifying" : naming ? "Finding names" : "Scanning";
  return (
    <button type="button" className="btn primary scan-btn running" onClick={onClick} aria-live="polite"
      title={`${phase}${scanning.total ? `: ${scanning.done} of ${scanning.total}` : ""}. Click to watch the scan.`}>
      <span className="scan-fill" style={{ width: `${pct}%` }} />
      <Icon name="refresh" size={16} />{phase}…{scanning.total > 0 && !naming && <span className="scan-pct">{pct}%</span>}
    </button>
  );
}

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
