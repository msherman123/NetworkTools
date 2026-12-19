import { useCallback, useEffect, useState } from "react";
import { api, post } from "./api";
import { useApp } from "./App";
import { DataGrid } from "./grid";
import { Icon } from "./icons";
import { Btn, Chip, Signal, useDialog } from "./ui";

const SERIES = 8;
const color = (i: number) => `var(--s${(i % SERIES) + 1})`;
const tone = (l: string) => (l === "bad" ? "bad" : l === "warn" ? "warn" : l === "ok" ? "ok" : "neutral") as any;

function Channels24({ aps }: { aps: any[] }) {
  const W = 640, H = 170, x0 = 24, x1 = W - 10;
  const x = (ch: number) => x0 + ((ch + 1) / 16) * (x1 - x0);  // channels -1..15 span the axis
  const y = (pct: number) => H - (pct / 100) * (H - 16);
  const list = aps.filter((a) => a.band === "2.4 GHz" && a.channel && a.signal !== null).slice(0, 24);
  return (
    <svg className="chart wifi" viewBox={`0 0 ${W} ${H + 18}`} role="img" aria-label="2.4 GHz channel overlap">
      {[25, 50, 75, 100].map((p) => <line key={p} className="grid" x1={x0} x2={x1} y1={y(p)} y2={y(p)} />)}
      {list.map((a, i) => {
        const c = a.channel, top = y(a.signal);
        const d = `M ${x(c - 2)} ${H} C ${x(c - 1.5)} ${top}, ${x(c - 0.8)} ${top}, ${x(c)} ${top} S ${x(c + 1.5)} ${top}, ${x(c + 2)} ${H}`;
        return <g key={a.bssid}><path d={d} style={{ stroke: a.mine ? "var(--accent)" : color(i), fill: a.mine ? "var(--accent)" : color(i) }} className={a.mine ? "mine" : ""} />
          <text x={x(c)} y={top - 4} textAnchor="middle">{a.ssid || "hidden"}</text><title>{`${a.ssid || "Hidden"} · ch ${c} · ${a.signal}%`}</title></g>;
      })}
      <line className="axis" x1={x0} x2={x1} y1={H} y2={H} />
      {Array.from({ length: 13 }, (_, i) => i + 1).map((c) => <text key={c} x={x(c)} y={H + 13} textAnchor="middle" className={[1, 6, 11].includes(c) ? "strong" : ""}>{c}</text>)}
    </svg>
  );
}

function Channels5({ aps, band }: { aps: any[]; band: string }) {
  const list = aps.filter((a) => a.band === band && a.channel && a.signal !== null);
  const chans = [...new Set(list.map((a) => a.channel))].sort((a, b) => a - b);
  if (!chans.length) return null;
  const W = 640, H = 150, x0 = 24, x1 = W - 10, step = (x1 - x0) / (chans.length + 1);
  const y = (pct: number) => H - (pct / 100) * (H - 16);
  return (
    <svg className="chart wifi" viewBox={`0 0 ${W} ${H + 18}`} role="img" aria-label={`${band} channels`}>
      {[25, 50, 75, 100].map((p) => <line key={p} className="grid" x1={x0} x2={x1} y1={y(p)} y2={y(p)} />)}
      {list.map((a, i) => {
        const cx = x0 + (chans.indexOf(a.channel) + 1) * step, w = Math.min(step * 0.42, 40), top = y(a.signal);
        return <g key={a.bssid}><path d={`M ${cx - w} ${H} L ${cx - w * 0.6} ${top} L ${cx + w * 0.6} ${top} L ${cx + w} ${H}`}
          style={{ stroke: a.mine ? "var(--accent)" : color(i), fill: a.mine ? "var(--accent)" : color(i) }} className={a.mine ? "mine" : ""} />
          <title>{`${a.ssid || "Hidden"} · ch ${a.channel} · ${a.signal}%`}</title></g>;
      })}
      <line className="axis" x1={x0} x2={x1} y1={H} y2={H} />
      {chans.map((c, i) => <text key={c} x={x0 + (i + 1) * step} y={H + 13} textAnchor="middle">{c}</text>)}
    </svg>
  );
}

function SignalOverTime({ aps, duration }: { aps: any[]; duration: number }) {
  const top = aps.filter((a) => a.history.length > 1).slice(0, SERIES);
  if (!top.length) return <div className="muted">Signal history appears after a few scans.</div>;
  const W = 640, H = 160, x0 = 30, x1 = W - 8, T = Math.max(duration, ...top.flatMap((a) => a.history.map((h: any) => h[0])), 1);
  const x = (t: number) => x0 + (t / T) * (x1 - x0), y = (p: number) => H - (p / 100) * (H - 8);
  return (
    <div>
      <svg className="chart wifi" viewBox={`0 0 ${W} ${H + 18}`} role="img" aria-label="Signal over time">
        {[25, 50, 75, 100].map((p) => <g key={p}><line className="grid" x1={x0} x2={x1} y1={y(p)} y2={y(p)} /><text x={2} y={y(p) + 3}>{p}%</text></g>)}
        {top.map((a, i) => <polyline key={a.bssid} className="sig" style={{ stroke: a.mine ? "var(--accent)" : color(i) }}
          points={a.history.filter((h: any) => h[1] !== null).map((h: any) => `${x(h[0])},${y(h[1])}`).join(" ")} />)}
        <line className="axis" x1={x0} x2={x1} y1={H} y2={H} />
        <text x={x0} y={H + 13}>0 s</text><text x={x1} y={H + 13} textAnchor="end">{Math.round(T)} s</text>
      </svg>
      <div className="row wrap" style={{ gap: 12, fontSize: "var(--fs-caption)" }}>
        {top.map((a, i) => <span key={a.bssid} className="row" style={{ gap: 8 }}><span className="key" style={{ background: a.mine ? "var(--accent)" : color(i) }} />{a.ssid || "Hidden"} <span className="muted mono">{a.bssid.slice(-5)}</span></span>)}
      </div>
    </div>
  );
}

export function WifiView({ r }: { r: any }) {
  const me = r.connected.find((c: any) => (c.state || "").toLowerCase() === "connected");
  const flagged = r.aps.filter((a: any) => a.flags.some((f: any) => f.level === "bad" || f.level === "warn"));
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="statrow">
        <div><b>{r.aps.length}</b><small>access points · {r.samples} scans over {r.duration} s</small></div>
        <div><b>{flagged.length}</b><small>flagged for security</small></div>
        {me && <div><b>{me.ssid}</b><small>you: ch {me.channel} · {me.signal} · {me.rx_mbps ? `${me.rx_mbps} Mbps` : me.radio}</small></div>}
        {Object.entries(r.recommend).map(([b, c]: any) => <div key={b}><b>Channel {c}</b><small>quietest on {b}</small></div>)}
      </div>
      {r.live && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Still watching. These charts update every few scans.</div>}
      <div className="grid g2" style={{ gap: 16 }}>
        {r.channels["2.4 GHz"] && <div><div className="label">2.4 GHz channels (1, 6 and 11 do not overlap)</div><Channels24 aps={r.aps} /></div>}
        {r.channels["5 GHz"] && <div><div className="label">5 GHz channels</div><Channels5 aps={r.aps} band="5 GHz" /></div>}
        {r.channels["6 GHz"] && <div><div className="label">6 GHz channels</div><Channels5 aps={r.aps} band="6 GHz" /></div>}
        <div><div className="label">Signal over time (strongest {Math.min(SERIES, r.aps.length)})</div><SignalOverTime aps={r.aps} duration={r.duration} /></div>
      </div>
      <DataGrid id="wifi-aps" rows={r.aps} title="Access points" search rowKey={(a: any) => a.bssid} rowClass={(a: any) => (a.mine ? "sel" : "")} cols={[
        { key: "ssid", label: "Network", value: (a: any) => a.ssid || "Hidden", render: (a: any) => <span className="stack"><b style={{ fontWeight: 600 }}>{a.ssid || <i className="muted">Hidden</i>} {a.mine && <Chip sm tone="accent">connected</Chip>}</b><small>{a.vendor || ""}{a.stations !== undefined ? ` · ${a.stations} clients` : ""}</small></span> },
        { key: "bssid", label: "BSSID", addr: "mac" },
        { key: "channel", label: "Band · Ch", value: (a: any) => a.channel ?? "", render: (a: any) => <span className="nowrap">{a.band} · {a.channel ?? "—"}</span> },
        { key: "signal", label: "Signal", num: true, render: (a: any) => <Signal value={a.signal} unit="pct" /> },
        { key: "range", label: "Range", num: true, value: (a: any) => a.signal_max, render: (a: any) => <span className="muted">{a.signal_min}–{a.signal_max}%</span> },
        { key: "auth", label: "Security", render: (a: any) => <span className="nowrap">{a.auth}<small className="muted"> · {a.encryption}</small></span> },
        { key: "flags", label: "Flags", value: (a: any) => a.flags.map((f: any) => f.short).join(" "), render: (a: any) => <span className="row wrap" style={{ gap: 4 }}>{a.flags.filter((f: any) => f.level !== "info" || !a.ssid || f.text.startsWith("Hidden")).map((f: any, i: number) =>
          <span key={i} title={f.text}><Chip sm tone={tone(f.level)}>{f.short}</Chip></span>)}</span> },
      ]} />
    </div>
  );
}

// ---- Connect and disconnect -----------------------------------------------------------------------------------
export interface WifiIface { name: string; state: string | null; ssid: string | null; bssid: string | null; signal_pct: number | null;
  channel: number | null; band: string | null; radio: string | null; auth: string | null; rx_mbps: string | null; description: string | null }
export interface WifiStatus { interfaces: WifiIface[]; profiles: string[] }

const WIFI_CHANGED = "nt-wifi-changed";
const isUp = (i: WifiIface) => (i.state || "").toLowerCase() === "connected";

/** This PC's Wi-Fi link and saved networks, refreshed after Connect or Disconnect and every 15 seconds. */
export function useWifiStatus() {
  const [st, setSt] = useState<WifiStatus | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => api<WifiStatus>("/api/wifi/status").then((s) => { setSt(s); setErr(""); }).catch((e) => setErr(e.message)), []);
  useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    addEventListener(WIFI_CHANGED, load);
    return () => { clearInterval(t); removeEventListener(WIFI_CHANGED, load); };
  }, [load]);
  return { st, err, reload: load };
}

const needsKey = (auth: string, enc: string) => !/^open$/i.test(auth || "") || /wep/i.test(enc || "");
const enterprise = (auth: string) => /enterprise|^wpa2?$|^wpa3$/i.test((auth || "").trim());

function PasswordDialog({ net, onClose, onDone }: { net: any; onClose: () => void; onDone: (msg: string) => void }) {
  const [pw, setPw] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const ref = useDialog(onClose, !busy);
  const go = async (e: any) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      await post("/api/wifi/connect", { ssid: net.ssid, password: pw, auth: net.auth, encryption: net.encryption });
      onDone(`Connected to ${net.ssid}`);
      onClose();
    } catch (e2: any) { setErr(e2.message); } finally { setBusy(false); }
  };
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <form className="modal card" role="dialog" aria-modal="true" aria-labelledby="wifi-pw-title" ref={ref as any} tabIndex={-1} style={{ width: "min(440px, 100%)" }} onSubmit={go}>
        <h2 id="wifi-pw-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>Connect to {net.ssid}</h2>
        <div className="muted">{net.auth}{net.encryption ? ` · ${net.encryption}` : ""}. Windows saves the network for your account, so next time Connect needs no password.</div>
        <label className="field"><span>Password</span>
          <span className="pw">
            <input className="input" type={show ? "text" : "password"} value={pw} autoComplete="off" onChange={(e) => setPw(e.target.value)} required minLength={8} maxLength={64} />
            <button type="button" aria-label={show ? "Hide password" : "Show password"} onClick={() => setShow(!show)}><Icon name={show ? "eyeoff" : "eye"} size={16} /></button>
          </span>
        </label>
        {err && <div className="banner bad" role="alert">{err}</div>}
        <div className="row" style={{ justifyContent: "flex-end", gap: 8 }}>
          <Btn onClick={onClose} disabled={busy}>Cancel</Btn>
          <Btn type="submit" kind="primary" disabled={busy || pw.length < 8}>{busy ? "Connecting…" : "Connect"}</Btn>
        </div>
      </form>
    </div>
  );
}

/** Connect or Disconnect for one network; asks for a password only when Windows has none saved. */
function LinkButton({ net, status }: { net: any; status: WifiStatus | null }) {
  const { toast } = useApp();
  const [busy, setBusy] = useState(false);
  const [ask, setAsk] = useState(false);
  const link = status?.interfaces.find((i) => isUp(i) && i.ssid === net.ssid);
  const here = status?.interfaces.find((i) => isUp(i) && i.bssid === net.bssid);
  const done = (msg: string) => { toast(msg); dispatchEvent(new Event(WIFI_CHANGED)); };
  if (!net.ssid) return <span className="muted" title="Hidden networks need their name: connect from the Windows Wi-Fi menu">—</span>;
  if (link) return (
    <Btn sm icon="x" disabled={busy} title={here ? "Disconnect this PC from the network" : `Connected to ${net.ssid} through another access point`}
      onClick={async () => { setBusy(true); try { await post("/api/wifi/disconnect", { interface: link.name }); done(`Disconnected from ${net.ssid}`); } catch (e: any) { toast(e.message, "bad"); } finally { setBusy(false); } }}>
      {busy ? "Disconnecting…" : "Disconnect"}
    </Btn>
  );
  const saved = !!status?.profiles.includes(net.ssid);
  const connect = async () => {
    if (!saved && enterprise(net.auth)) { toast(`${net.ssid} needs a user name or certificate. Connect once from the Windows Wi-Fi menu; after that Connect works here.`, "bad"); return; }
    if (!saved && needsKey(net.auth, net.encryption)) { setAsk(true); return; }
    setBusy(true);
    try { await post("/api/wifi/connect", { ssid: net.ssid, auth: net.auth, encryption: net.encryption }); done(`Connected to ${net.ssid}`); }
    catch (e: any) { toast(e.message, "bad"); if (saved && needsKey(net.auth, net.encryption)) setAsk(true); }
    finally { setBusy(false); }
  };
  return (
    <>
      <Btn sm icon="connect" disabled={busy} onClick={connect} title={saved ? "Connect with the saved settings" : "Connect (asks for the password)"}>{busy ? "Connecting…" : "Connect"}</Btn>
      {ask && <PasswordDialog net={net} onClose={() => setAsk(false)} onDone={done} />}
    </>
  );
}

/** Wi-Fi scanner results: every network with its signal and a Connect or Disconnect button. */
export function WifiScanView({ d }: { d: any }) {
  const { st } = useWifiStatus();
  const nets: any[] = d?.networks || [];
  const up = (n: any) => !!st?.interfaces.some((i) => isUp(i) && i.bssid === n.bssid);
  return (
    <DataGrid id="wifi-scan" rows={nets} title="Nearby networks" search={nets.length > 12} rowKey={(n: any) => n.bssid} rowClass={(n: any) => (up(n) ? "sel" : "")} cols={[
      { key: "label", label: "Network", render: (n: any) => <span className="stack"><b style={{ fontWeight: 600 }}>{n.ssid || <i className="muted">{n.label}</i>} {up(n) && <Chip sm tone="accent">connected</Chip>}{st?.profiles.includes(n.ssid) && !up(n) && <span className="muted" style={{ fontWeight: 400 }}> · saved</span>}</b><small>{n.vendor || ""}</small></span> },
      { key: "signal", label: "Signal", num: true, render: (n: any) => <Signal value={n.signal} unit="pct" /> },
      { key: "channel", label: "Band · Ch", value: (n: any) => n.channel ?? "", render: (n: any) => <span className="nowrap">{n.band || "—"} · {n.channel ?? "—"}</span> },
      { key: "auth", label: "Security", render: (n: any) => <span className="nowrap">{n.auth}<small className="muted"> · {n.encryption}</small></span> },
      { key: "bssid", label: "BSSID", addr: "mac" },
      { key: "radio", label: "Radio" },
      { key: "act", label: "", value: () => "", render: (n: any) => <LinkButton net={n} status={st} /> },
    ]} />
  );
}

/** Shown above the Wi-Fi scanner without a scan: what this PC is connected to, with Disconnect. */
export function WifiPanel() {
  const { toast } = useApp();
  const { st, err, reload } = useWifiStatus();
  const [busy, setBusy] = useState("");
  const disconnect = async (i: WifiIface) => {
    setBusy(i.name);
    try { await post("/api/wifi/disconnect", { interface: i.name }); toast(`Disconnected from ${i.ssid}`); dispatchEvent(new Event(WIFI_CHANGED)); }
    catch (e: any) { toast(e.message, "bad"); } finally { setBusy(""); }
  };
  return (
    <section className="card" aria-label="This PC's Wi-Fi">
      <div className="card-head"><h2>This PC's Wi-Fi</h2>
        <button type="button" className="iconbtn sm" title="Refresh" aria-label="Refresh" onClick={reload}><Icon name="refresh" size={16} /></button></div>
      {err ? <div className="muted">{err}</div> : !st ? <div className="muted">Reading Wi-Fi…</div>
        : !st.interfaces.length ? <div className="muted">No Wi-Fi adapter found.</div>
        : st.interfaces.map((i) => (
          <div key={i.name} className="linkrow">
            <Icon name="wifi" size={16} />
            <span className="grow" style={{ display: "flex", flexDirection: "column", gap: 2 }}>
              <b>{isUp(i) ? i.ssid : "Not connected"}</b>
              <small className="muted">{i.name}{isUp(i) ? ` · ${i.band || i.radio || ""}${i.channel ? ` · channel ${i.channel}` : ""}${i.rx_mbps ? ` · ${i.rx_mbps} Mbps` : ""}` : ` · ${st.profiles.length} saved networks. Scan, then press Connect on one.`}</small>
            </span>
            {isUp(i) && <Signal value={i.signal_pct} unit="pct" />}
            {isUp(i) && <Btn sm icon="x" disabled={busy === i.name} onClick={() => disconnect(i)}>{busy === i.name ? "Disconnecting…" : "Disconnect"}</Btn>}
          </div>
        ))}
    </section>
  );
}
