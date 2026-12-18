import { useEffect, useState } from "react";
import { api, post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { Btn, Chip, Tile } from "./ui";

// Connect > Serial: pick a COM port and its line settings, optionally find the speed, and open it in the terminal.

interface Port { port: string; description: string; manufacturer: string; chip: string; usb: string; hint: string }
const BAUDS = [300, 1200, 2400, 4800, 9600, 14400, 19200, 38400, 57600, 115200, 230400, 460800, 921600];
const FLOW_SHORT: Record<string, string> = { rtscts: "RTS/CTS", xonxoff: "XON/XOFF", dsrdtr: "DSR/DTR" };
const KEY = "nt-serial";
const BASE = { port: "", baud: 9600, data_bits: 8, parity: "none", stop_bits: "1", flow: "none", newline: "cr", break_on_open: false };

export function SerialPanel({ onOpen }: { onOpen: (s: { id: string; title: string; detail: string; kind?: string }) => void }) {
  const { toast } = useApp();
  const [ports, setPorts] = useState<Port[] | null>(null);
  const [loadErr, setLoadErr] = useState("");
  const [cfg, setCfg] = useState(() => {
    try { return { ...BASE, ...JSON.parse(localStorage.getItem(KEY) || "{}") }; } catch { return BASE; }
  });
  const [busy, setBusy] = useState<"" | "open" | "detect">("");
  const [customBaud, setCustomBaud] = useState(() => !BAUDS.includes(Number(cfg.baud)));
  const [detected, setDetected] = useState<any[] | null>(null);
  const set = (k: string, v: any) => setCfg((c: any) => ({ ...c, [k]: v }));

  const load = () => {
    setLoadErr("");
    api<Port[]>("/api/serial/ports").then((p) => {
      setPorts(p);
      if (p.length && !p.some((x) => x.port === cfg.port)) set("port", p[0].port);
    }).catch((e) => { setPorts([]); setLoadErr(e.message); });
  };
  useEffect(load, []); // eslint-disable-line react-hooks/exhaustive-deps
  // look again when coming back to the window, so a cable plugged in meanwhile shows up
  useEffect(() => { const f = () => load(); window.addEventListener("focus", f); return () => window.removeEventListener("focus", f); }, [cfg.port]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { localStorage.setItem(KEY, JSON.stringify(cfg)); }, [cfg]);

  const open = async () => {
    setBusy("open");
    try { onOpen(await post("/api/serial/sessions", cfg)); } catch (e: any) { toast(e.message, "bad"); } finally { setBusy(""); }
  };
  const detect = async () => {
    setBusy("detect"); setDetected(null);
    try {
      const r = await post<any[]>("/api/serial/detect", cfg);
      setDetected(r);
      if (r[0]?.bytes && r[0].score >= 0.5) { set("baud", r[0].baud); setCustomBaud(!BAUDS.includes(r[0].baud)); toast(`${cfg.port} talks at ${r[0].baud} baud`); }
      else toast(r.some((x) => x.bytes) ? "Nothing was clearly readable. Try another speed by hand." : "Nothing came back at any speed", "bad");
    } catch (e: any) { toast(e.message, "bad"); } finally { setBusy(""); }
  };
  const cur = ports?.find((p) => p.port === cfg.port);
  const sel = (k: string, items: [string | number, string][]) => (
    <select className="input" value={cfg[k]} onChange={(e) => set(k, typeof items[0][0] === "number" ? Number(e.target.value) : e.target.value)}>
      {items.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {loadErr && <div className="banner bad">{loadErr}</div>}
      {ports && ports.length === 0 && !loadErr && (
        <div className="banner accent"><span className="grow">No serial ports found. Plug in the console cable. If it still doesn't show,
          Windows needs the cable's driver (FTDI, Prolific, Silicon Labs CP210x or WCH CH340).</span><Btn sm icon="refresh" onClick={load}>Refresh</Btn></div>)}
      <div className="formgrid" style={{ gridTemplateColumns: "minmax(0, 2fr) minmax(120px, 1fr)" }}>
        <label className="field"><span>Port</span>
          <span className="row" style={{ gap: 8 }}>
            <select className="input grow" value={cfg.port} onChange={(e) => { set("port", e.target.value); setDetected(null); }}>
              {!ports?.length && <option value="">No ports</option>}
              {ports?.map((p) => <option key={p.port} value={p.port}>{p.port}{p.description ? ` · ${p.description}` : ""}</option>)}
            </select>
            <button type="button" className="iconbtn" aria-label="Refresh the port list" title="Refresh the port list" onClick={load}><Icon name="refresh" size={16} /></button>
          </span></label>
        <label className="field"><span>Speed (baud)</span>
          <select className="input mono" value={customBaud ? "custom" : String(cfg.baud)}
            onChange={(e) => { if (e.target.value === "custom") setCustomBaud(true); else { setCustomBaud(false); set("baud", Number(e.target.value)); } }}>
            {BAUDS.map((b) => <option key={b} value={b}>{b.toLocaleString()}</option>)}
            <option value="custom">Custom…</option>
          </select></label>
      </div>
      {cur && (cur.chip || cur.hint) && (
        <div className="row wrap" style={{ gap: 8 }}>
          <Tile icon="terminal" size={28} />
          {cur.chip && <Chip sm>{cur.chip}{cur.usb ? ` · ${cur.usb}` : ""}</Chip>}
          {cur.hint && <span className="dim" style={{ fontSize: "var(--fs-caption)" }}>{cur.hint}</span>}
        </div>)}
      <div className="formgrid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))" }}>
        {customBaud && <label className="field"><span>Custom speed</span>
          <input className="input mono" inputMode="numeric" value={cfg.baud || ""} placeholder="e.g. 74880"
            onChange={(e) => set("baud", Number(e.target.value.replace(/\D/g, "")) || 0)} /></label>}
        <label className="field"><span>Data bits</span>{sel("data_bits", [[8, "8"], [7, "7"], [6, "6"], [5, "5"]])}</label>
        <label className="field"><span>Parity</span>{sel("parity", [["none", "None"], ["even", "Even"], ["odd", "Odd"], ["mark", "Mark"], ["space", "Space"]])}</label>
        <label className="field"><span>Stop bits</span>{sel("stop_bits", [["1", "1"], ["1.5", "1.5"], ["2", "2"]])}</label>
        <label className="field"><span>Flow control</span>{sel("flow", [["none", "None"], ["xonxoff", "XON/XOFF (software)"], ["rtscts", "RTS/CTS (hardware)"], ["dsrdtr", "DSR/DTR (hardware)"]])}</label>
      </div>
      <div className="row wrap" style={{ gap: 8 }}>
        <span className="dim" style={{ fontSize: "var(--fs-caption)" }}>Line settings: <b className="mono">{cfg.baud || "?"} {cfg.data_bits}-{({ none: "N", even: "E", odd: "O", mark: "M", space: "S" } as any)[cfg.parity]}-{cfg.stop_bits}{cfg.flow !== "none" ? ` ${FLOW_SHORT[cfg.flow]}` : ""}</b></span>
        {(cfg.baud !== 9600 || cfg.data_bits !== 8 || cfg.parity !== "none" || cfg.stop_bits !== "1" || cfg.flow !== "none") &&
          <Btn sm kind="ghost" onClick={() => { setCustomBaud(false); setCfg((c: any) => ({ ...c, baud: 9600, data_bits: 8, parity: "none", stop_bits: "1", flow: "none" })); }}>Reset to 9600 8-N-1</Btn>}
      </div>
      <details className="adv">
        <summary>More options</summary>
        <div className="formgrid" style={{ marginTop: 12 }}>
          <label className="field"><span>Enter sends</span>{sel("newline", [["cr", "CR (most devices)"], ["crlf", "CR LF"]])}</label>
          <label className="check" style={{ alignSelf: "end" }}><input type="checkbox" checked={cfg.break_on_open} onChange={(e) => set("break_on_open", e.target.checked)} />Send a break when opening</label>
        </div>
      </details>
      <div className="row wrap">
        <Btn kind="primary" icon="terminal" disabled={!cfg.port || !!busy} onClick={open}>{busy === "open" ? "Opening…" : "Open terminal"}</Btn>
        <Btn icon="search" disabled={!cfg.port || !!busy} onClick={detect} title="Try common speeds and pick the one that gives readable text">
          {busy === "detect" ? "Trying speeds…" : "Find the speed"}</Btn>
        <Btn kind="ghost" icon="x" disabled={!!busy} title="Put the line settings back to 9600 8N1 and clear the speed results. Open terminals stay open."
          onClick={() => { setCfg({ ...BASE, port: ports?.[0]?.port || "" }); setDetected(null); }}>Clear</Btn>
      </div>
      {detected && (
        <div className="tablebox"><div className="scroll"><table className="t">
          <thead><tr><th>Speed</th><th>Readable</th><th className="num">Bytes</th><th>What came back</th><th /></tr></thead>
          <tbody>{detected.map((r) => (
            <tr key={r.baud}><td className="mono">{r.baud}</td>
              <td><Chip sm tone={r.score >= 0.8 ? "ok" : r.score >= 0.5 ? "warn" : "neutral"}>{Math.round(r.score * 100)}%</Chip></td>
              <td className="num">{r.bytes}</td><td className="mono ellipsis" style={{ maxWidth: 320 }}>{r.sample || <span className="muted">—</span>}</td>
              <td><Btn sm onClick={() => { set("baud", r.baud); setCustomBaud(!BAUDS.includes(r.baud)); }} disabled={cfg.baud === r.baud}>Use</Btn></td></tr>))}</tbody>
        </table></div></div>)}
      <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Network gear consoles (Cisco, Juniper, Aruba, HP) are usually 9600 baud; Linux boards,
        routers running OpenWrt and ESP32 or Arduino boards are usually 115200. Use the terminal's Send break button for ROMMON or password recovery.</div>
    </div>
  );
}
