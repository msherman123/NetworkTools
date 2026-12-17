import { useState } from "react";
import { ago, clock, dedupeJobs, Device, Job, patch } from "../api";
import { Icon } from "../icons";
import { IslandMap } from "../islandmap";
import { ctxMenu } from "../menu";
import { findGateway, MapLegend } from "../netmap";
import { statusChip } from "../jobview";
import { Btn, Chip, deviceName, realName, Tile } from "../ui";
import { DevicePanel, SEV_TONE, useOverview, Watching } from "./Overview";

/* Overview design B, "Console": the network's identity and health up top, then one console card with the
 * numbers on the left, the island map in the middle and what needs a look (or the selected device) on the
 * right. Below it, a timeline of what happened and the make-up of the network as a donut.
 * Native Windows app: same right-click menus as design A (devices, empty map, timeline runs); the health pill
 * and the KPI rail are left-click shortcuts. */

type V = NonNullable<ReturnType<typeof useOverview>>;

export default function OverviewB({ v }: { v: V }) {
  const { o, risks, mon, prefs, setPrefs, selId, setSelId, target, pcIp, here, nearby, sel, jobs, lastScan, newHere,
    runDiscovery, act, connect, deviceMenu, canvasMenu, runMenu, toolName, moreMenu, attention, setup, byCat, cells, go, runTool } = v;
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
          <span className="ovb-id-icon"><Icon name="lan" size={22} /></span>
          <div style={{ minWidth: 0 }}>
            <div className="ovb-eyebrow">Overview · active network</div>
            <h1>{net?.label || (target ? "This network" : "All networks")}</h1>
            <div className="ovb-facts">
              {target && <span><b>Network</b><span className="mono">{target}</span></span>}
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
          <Btn kind="primary" icon="refresh" onClick={runDiscovery}>Scan network</Btn>
        </div>
      </header>

      <section className="card ovb-console">
        <nav className="ovb-kpis" aria-label="Summary">
          {cells.map((c) => (
            <button key={c.label} type="button" className="ovb-kpi" onClick={() => go(c.href)}>
              <span className="ovb-kpi-icon"><Icon name={c.icon} size={15} /></span>
              <span className="ovb-kpi-text">
                <span className="ovb-kpi-label">{c.label}</span>
                <span className={`ovb-kpi-sub ${c.tone}`}>{c.sub}</span>
              </span>
              <span className="ovb-kpi-value">{c.v}</span>
            </button>
          ))}
          <button type="button" className="ovb-ping" onClick={() => (target ? runTool("ping", { host: target }, false) : go("tools/ping"))}>
            <Icon name="pulse" size={15} />Ping sweep<Icon name="chev" size={13} />
          </button>
        </nav>

        <div className="ovb-stage">
          <div className="ovb-stage-head">
            <div className="seg" role="tablist" aria-label="Show">
              {([["all", "All"], ["mine", "Mine"], ["new", "New"], ["unlabelled", "Not labelled"]] as const).map(([val, l]) => (
                <button key={val} role="tab" aria-selected={prefs.filter === val} className={prefs.filter === val ? "on" : ""} onClick={() => setPrefs({ filter: val })}>
                  {l}{val === "new" && newHere.length > 0 && <span className="seg-count">{newHere.length}</span>}
                </button>
              ))}
            </div>
            <MapLegend />
          </div>
          {here.length === 0 ? (
            <div className="nm nm-empty">
              <div className="nm-empty-art"><Icon name="discover" size={28} /></div>
              <h3>No devices on {target || "this network"} yet</h3>
              <p className="muted">A discovery finds everything that answers on your network. It takes about a minute.</p>
              <Btn kind="primary" icon="refresh" onClick={runDiscovery}>Scan network</Btn>
            </div>
          ) : (
            <IslandMap devices={here} pcIp={pcIp} target={target} prefs={prefs} selected={selId} onSelect={setSelId}
              onOpen={connect} deviceMenu={deviceMenu} canvasMenu={canvasMenu} onMore={() => go("devices")} />
          )}
          {nearby.length > 0 && (
            <div className="ovb-nearby">
              <Icon name="broadcast" size={14} /><span className="muted">Nearby</span>
              {nearby.slice(0, 6).map((d) => (
                <button key={d.id} type="button" className="ov-pill" onClick={() => go(`devices/${encodeURIComponent(d.bt_address || d.bssid || deviceName(d))}`)} {...ctxMenu(() => deviceMenu(d))}>
                  <Icon name={d.mediums.includes("Wi-Fi") ? "wifi" : "bluetooth"} size={13} />{deviceName(d)}
                </button>
              ))}
              {nearby.length > 6 && <a href="#/devices" className="ov-pill more">+{nearby.length - 6}</a>}
            </div>
          )}
        </div>

        <aside className="ovb-rail">
          {sel ? (
            <DevicePanel inline d={sel} onClose={() => setSelId(null)} menu={deviceMenu}
              onConnect={() => connect(sel)} onDossier={() => sel.ip && go(`investigate/${encodeURIComponent(sel.ip)}`)}
              onScan={() => sel.ip && runTool("port_scan", { target: sel.ip })}
              onMine={() => act(() => patch(`/api/devices/${sel.id}`, { owned: !sel.owned }), sel.owned ? "Label removed" : "Labelled as mine")} />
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
                  Label all {newHere.length} new as mine
                </Btn>
              )}
              {setup.length > 0 && (
                <div className="ov-setup">
                  <div className="ov-setup-head">Finish setting up <span>{3 - setup.length} of 3 done</span></div>
                  {setup.map((s) => (
                    <button key={s.text} type="button" className="ov-setup-row" onClick={s.act}><span className="ring" />{s.text}<Icon name="chev" size={13} /></button>
                  ))}
                </div>
              )}
            </>
          )}
        </aside>
      </section>

      <div className="ovb-lower">
        <section className="card">
          <div className="card-head">
            <div className="ovb-tabs" role="tablist">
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
      <div style={{ height: 40 }} />
    </div>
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
