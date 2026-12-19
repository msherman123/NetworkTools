import { useCallback, useEffect, useState } from "react";
import { ago, api } from "../api";
import { useApp } from "../App";
import { Btn, Chip } from "../ui";
import { AlertStrip } from "./Monitor";
import { ProgramPanel } from "../programs";
import { AddrMenu, DataGrid } from "../grid";

async function put(body: any) {
  const token = document.querySelector<HTMLMetaElement>('meta[name="nt-token"]')?.content ?? "";
  const res = await fetch("/api/watch", { method: "PUT", headers: { "Content-Type": "application/json", "X-NT-Token": token }, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Could not save");
  return data;
}

export function NetworkWatch() {
  const { toast } = useApp();
  const [w, setW] = useState<any>(null);
  const [newDhcp, setNewDhcp] = useState("");
  const load = useCallback(() => { api("/api/watch").then(setW).catch(() => {}); }, []);
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t); }, [load]);
  const save = async (changes: any) => { try { setW({ ...w, ...(await put(changes)) }); } catch (e: any) { toast(e.message, "bad"); } };
  if (!w) return <div className="skeleton-list"><span className="skel" /><span className="skel" /><span className="skel" /></div>;
  const s = w.settings, st = w.status;
  const known: string[] = s.known_dhcp;

  return (
    <div className="stackcol">
        <AlertStrip source="watch" />
        <section className="card">
          <div className="card-head">
            <h2>New devices and rogue DHCP servers</h2>
            <label className="switch"><input type="checkbox" checked={s.enabled} onChange={(e) => save({ enabled: e.target.checked })} />
              <span>{s.enabled ? "On" : "Off"}</span></label>
          </div>
          <p className="dim" style={{ marginTop: 0 }}>Alerts when a device appears on the network for the first time, and when a DHCP server other than the ones you expect hands out addresses.
            The first look learns what is already there without alerting.</p>
          {/* hides itself once both are found; Npcap alone can be missing even when Wireshark is there */}
          <ProgramPanel compact ids={["wireshark", "npcap"]} required
            title="Rogue DHCP alerts need Wireshark and Npcap. Until then, new devices come from this PC's ARP table every 30 seconds." />
          {s.enabled && (
            <div className="statrow" style={{ marginBottom: 12 }}>
              <div><b>{st.listening ? "Listening" : st.running ? "ARP table only" : "Stopped"}</b><small>{st.running && st.started ? `since ${new Date(st.started * 1000).toLocaleTimeString()}` : "mode"}</small></div>
              <div><b>{st.packets.toLocaleString()}</b><small>ARP and DHCP packets</small></div>
              <div><b>{st.arp_polls}</b><small>ARP table checks</small></div>
              <div><b>{st.new_devices}</b><small>new devices this session</small></div>
            </div>
          )}
          {s.enabled && st.last_error && <div className="banner bad" style={{ marginBottom: 12 }}><span className="grow">{st.last_error}</span></div>}
          {st.command && <div className="muted mono" style={{ fontSize: "var(--fs-caption)", marginBottom: 12 }}>&gt; {st.command}</div>}
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <label className="field" style={{ maxWidth: 420 }}><span>Listen on</span>
              <select className="input" value={s.interface} onChange={(e) => save({ interface: e.target.value })} disabled={!w.passive_available}
                title={w.passive_available ? "Network card to listen on" : "Needs Wireshark"}>
                <option value="">Automatic</option>
                {w.interfaces.map((i: any) => <option key={i.device} value={i.device}>{i.name}</option>)}
              </select>
              <small>Automatic uses the first network card that is connected.</small></label>
            <div className="row wrap" style={{ gap: 24 }}>
              <label className="check"><input type="checkbox" checked={s.alert_new_devices} onChange={(e) => save({ alert_new_devices: e.target.checked })} /><span>Alert on new devices</span></label>
              <label className="check"><input type="checkbox" checked={s.alert_dhcp} onChange={(e) => save({ alert_dhcp: e.target.checked })} /><span>Alert on unexpected DHCP servers</span></label>
            </div>
          </div>
        </section>

        <section className="card">
          <div className="card-head"><h2>DHCP servers</h2></div>
          <div className="label">Expected (no alert)</div>
          <div className="row wrap" style={{ gap: 8, marginBottom: 16 }}>
            {known.length === 0 && <span className="muted">None yet. When you turn the watch on, this PC's own DHCP server is added.</span>}
            {known.map((ip) => (
              <span key={ip} className="chip ok mono">{ip}<button className="chipx" aria-label={`Remove ${ip}`} onClick={() => save({ known_dhcp: known.filter((x) => x !== ip) })}>×</button></span>
            ))}
            <form className="row" style={{ gap: 8 }} onSubmit={(e) => { e.preventDefault(); if (newDhcp.trim()) { save({ known_dhcp: [...known, newDhcp.trim()] }); setNewDhcp(""); } }}>
              <input className="input sm" style={{ width: 180 }} placeholder="Add an IP address" value={newDhcp} onChange={(e) => setNewDhcp(e.target.value)} />
              <Btn sm type="submit" icon="plus">Add</Btn>
            </form>
          </div>
          <div className="label">Seen since the watch started</div>
          {w.dhcp_servers.length === 0 ? <div className="muted">{w.passive_available ? "No DHCP offers seen yet. They appear when any device asks for an address." : "Needs Wireshark to see DHCP traffic."}</div> : (
            <DataGrid id="watch-dhcp" rows={w.dhcp_servers} rowKey={(d: any) => d.ip} cols={[
              { key: "ip", label: "Server", addr: false, render: (d: any) => <span className="addrcell mono">{d.ip} {d.known ? <Chip sm tone="ok">expected</Chip> : <Chip sm tone="bad">unexpected</Chip>}<AddrMenu value={d.ip} kind="ip" /></span> },
              { key: "mac", label: "MAC", addr: "mac" }, { key: "router", label: "Gateway it gives", addr: "ip" },
              { key: "dns", label: "DNS it gives", mono: true, value: (d: any) => (d.dns || []).join(", ") },
              { key: "count", label: "Replies", num: true }, { key: "last", label: "Last seen", render: (d: any) => ago(d.last) },
              { key: "act", label: "", value: () => "", render: (d: any) => !d.known && <Btn sm icon="check" onClick={() => save({ known_dhcp: [...known, d.ip] })}>Mark expected</Btn> },
            ]} />
          )}
        </section>
    </div>
  );
}
