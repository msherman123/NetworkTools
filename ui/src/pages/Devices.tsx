import { useCallback, useEffect, useMemo, useState } from "react";
import { ago, api, del, Device, onEvent, patch, post } from "../api";
import { isPinned, pinHost, unpinHost, useQuick } from "../quick";
import { useApp } from "../App";
import { startJob } from "../jobs";
import { Icon } from "../icons";
import { Skeleton } from "../shell";
import { BackButton, useBackLayer } from "../nav";
import { AddrMenu, DataGrid } from "../grid";
import { MenuSpec } from "../menu";
import { Bars, Btn, Chip, deviceIcon, deviceName, Empty, FilterChip, PageHead, realName, Search, Tile } from "../ui";

const MEDIUMS = ["LAN", "Wi-Fi", "Bluetooth LE", "mDNS", "SSDP"];

/** Open ports: a full port scan's results plus the quick check that discovery and Identify devices run. */
export function openPorts(d: Device): { port: number; protocol: string; service: string; product: string }[] {
  const rows = (v: any) => (Array.isArray(v) ? v.filter((p: any) => p && typeof p === "object" && typeof p.port === "number") : []);
  const full = rows(d.extra?.services);
  const seen = new Set(full.map((p: any) => p.port));
  return [...full, ...rows(d.extra?.quick_ports).filter((p: any) => !seen.has(p.port))].sort((a, b) => a.port - b.port);
}

export interface ConnectOption { key: string; label: string; icon: string; title: string; web?: { port: number; scheme: "http" | "https" }; route?: string }
/** Ways to connect to a device, from its known open ports, most useful first. Empty when no ports are known. */
export function connectOptions(d: Device): ConnectOption[] {
  if (!d.ip) return [];
  const ip = d.ip, ports = new Set(openPorts(d).map((p) => p.port)), out: ConnectOption[] = [];
  const add = (p: number, key: string, label: string, icon: string, proto: string) =>
    ports.has(p) && out.push({ key, label, icon, title: `${label} on port ${p}`, route: `connect/${proto}/${ip}/${p}` });
  add(22, "ssh", "SSH", "terminal", "ssh");
  add(3389, "rdp", "Remote Desktop", "monitor", "rdp");
  for (const p of WEB_PORTS) if (ports.has(p) && !(p === 80 && ports.has(443))) { // 80 usually just redirects to 443
    const scheme = [80, 8080, 5000, 8008].includes(p) ? "http" : "https";
    out.push({ key: `web${p}`, label: [80, 443].includes(p) ? "Web page" : `Web :${p}`, icon: "external", title: `Open ${scheme}://${ip}:${p} in your browser`, web: { port: p, scheme } });
  }
  add(445, "smb", "File shares", "folder", "smb");
  add(23, "telnet", "Telnet", "terminal", "telnet");
  return out;
}

const WEB_PORTS = [443, 80, 8443, 8080, 5000, 5001, 8006, 9443];
export function webPort(d: Device): { port: number; scheme: "http" | "https" } | null {
  const ports = openPorts(d).map((p) => p.port);
  const hit = WEB_PORTS.find((p) => ports.includes(p));
  if (!hit) return null;
  return { port: hit, scheme: [80, 8080, 5000].includes(hit) ? "http" : "https" };
}

export default function Devices({ arg }: { arg?: string }) {
  useQuick(); // keeps the pin state fresh for the right-click menu
  const { go, toast, runTool } = useApp();
  const [devices, setDevices] = useState<Device[] | null>(null);
  const [q, setQ] = useState(arg || "");
  const [medium, setMedium] = useState<string>("");
  const [only, setOnly] = useState<"" | "owned" | "new">("");
  const [selId, setSelId] = useState<number | null>(null);

  const load = useCallback(() => { api<Device[]>("/api/devices").then(setDevices).catch(() => setDevices([])); }, []);
  useEffect(() => { load(); return onEvent((m) => { if (m.type === "devices_changed") load(); }); }, [load]);
  useEffect(() => { setQ(arg || ""); }, [arg]);

  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (devices || []).filter((d) => {
      if (medium && !d.mediums.includes(medium)) return false;
      if (only === "owned" && !d.owned) return false;
      if (only === "new" && !d.is_new) return false;
      if (!needle) return true;
      return [d.name, d.hostname, d.ip, d.mac, d.vendor, d.bt_address, d.bssid, d.kind].some((v) => v && v.toLowerCase().includes(needle));
    });
  }, [devices, q, medium, only]);

  const sel = list.find((d) => d.id === selId) || null;
  const selName = sel ? deviceName(sel) : null;
  useBackLayer(!!sel, selName || "", () => setSelId(null));
  const count = (m: string) => (devices || []).filter((d) => d.mediums.includes(m)).length;

  if (devices === null) return <Skeleton rows={8} />;

  // right-click on a device: the same actions as its detail panel
  const act = (fn: () => Promise<any>, ok: string) => fn().then(() => { toast(ok); load(); }).catch((e: any) => toast(e.message, "bad"));
  const copy = (v: string, what: string) => { navigator.clipboard.writeText(v); toast(`Copied the ${what}`); };
  const deviceMenu = (d: Device): MenuSpec => {
    const web = webPort(d);
    const ip = d.ip;
    return { label: `Actions for ${deviceName(d)}`, head: deviceName(d), width: 240, items: [
      { icon: "info", label: selId === d.id ? "Hide details" : "Details", onClick: () => setSelId(selId === d.id ? null : d.id) },
      ip && { icon: "connect", label: "Connect", hint: "Double-click", onClick: () => go(`connect/${encodeURIComponent(ip)}`) },
      ip && { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(ip)}`) },
      ip && { icon: "scan", label: "Scan ports", onClick: () => runTool("port_scan", { target: ip }) },
      ip && web && { icon: "external", label: `Open web UI :${web.port}`, onClick: () => act(() => post("/api/connect", { kind: "web", host: ip, port: web.port, scheme: web.scheme }), "Opened the web UI in your browser") },
      "-",
      ip && { icon: "pin", label: isPinned(ip) ? "Unpin from Quick connect" : "Pin to Quick connect", onClick: () => act(() => (isPinned(ip) ? unpinHost(ip) : pinHost(ip)), isPinned(ip) ? "Unpinned" : "Pinned to Quick connect on the Overview") },
      { icon: "shield", label: d.owned ? "Unmark as known" : "Mark as known", title: "Known devices are no longer flagged as new", onClick: () => act(() => patch(`/api/devices/${d.id}`, { owned: !d.owned }), d.owned ? "No longer marked as known" : "Marked as known") },
      { icon: "edit", label: "Rename…", onClick: () => { setSelId(d.id); setTimeout(() => document.querySelector<HTMLInputElement>(".side .title-input")?.select(), 60); } },
      "-",
      ip && { icon: "copy", label: "Copy IP address", onClick: () => copy(ip, "IP address") },
      d.mac && { icon: "copy", label: "Copy MAC", onClick: () => copy(d.mac!, "MAC") },
      d.bt_address && { icon: "copy", label: "Copy Bluetooth address", onClick: () => copy(d.bt_address!, "Bluetooth address") },
      d.bssid && { icon: "copy", label: "Copy BSSID", onClick: () => copy(d.bssid!, "BSSID") },
      "-",
      { icon: "trash", label: "Forget device", danger: true, title: "Removes it from the list; it comes back if it is seen again",
        onClick: () => act(() => del(`/api/devices/${d.id}`), "Device removed").then(() => { if (selId === d.id) setSelId(null); }) },
    ] };
  };

  return (
    <div className="page">
      <PageHead title="Devices" sub="Everything seen on your network and nearby. Select one for details and actions.">
        <Btn icon="discover" kind="primary" onClick={() => go("tools/lan_discovery")}>Discover</Btn>
        <Btn kind="ghost" icon="wifi" onClick={() => go("tools/wifi_scan")}>Wi-Fi scan</Btn>
        <Btn kind="ghost" icon="bluetooth" onClick={() => go("tools/ble_scan")}>Bluetooth scan</Btn>
      </PageHead>

      {devices.length === 0 ? (
        <div className="card">
          <Empty icon="discover" title="No devices yet">
            Run a discovery on a subnet, or a Wi-Fi or Bluetooth scan, and devices will appear here.
            <div className="row" style={{ justifyContent: "center", marginTop: 16 }}>
              <Btn icon="discover" onClick={() => go("tools/lan_discovery")}>Run discovery</Btn>
            </div>
          </Empty>
        </div>
      ) : (
        <div className="split">
          <div className="grow" style={{ minWidth: 0 }}>
            <DataGrid<Device> id="devices" rows={list} rowKey={(d) => d.id} selected={(d) => d.id === selId}
              onRowClick={(d) => setSelId(d.id === selId ? null : d.id)} empty="No devices match these filters."
              rowMenu={deviceMenu} onRowDoubleClick={(d) => { if (d.ip) go(`connect/${encodeURIComponent(d.ip)}`); }}
              noun={["device", "devices"]}
              title={<span className="row wrap" style={{ gap: 8 }}>
                <FilterChip label="All" on={!medium && !only} count={devices.length} onClick={() => { setMedium(""); setOnly(""); }} />
                {MEDIUMS.filter((m) => count(m) > 0).map((m) => (
                  <FilterChip key={m} label={m} on={medium === m} count={count(m)} onClick={() => setMedium(medium === m ? "" : m)} />
                ))}
                <FilterChip label="Known" icon="shield" on={only === "owned"} count={devices.filter((d) => d.owned).length} onClick={() => setOnly(only === "owned" ? "" : "owned")} />
                <FilterChip label="New" on={only === "new"} count={devices.filter((d) => d.is_new).length} onClick={() => setOnly(only === "new" ? "" : "new")} />
              </span>}
              toolbar={<Search value={q} onChange={setQ} placeholder="Filter devices" />}
              cols={[
                { key: "name", label: "Device", value: (d) => deviceName(d), render: (d) => (
                  <span className="row" style={{ gap: 12 }}>
                    <Tile icon={deviceIcon(d)} size={32} tone={d.owned ? "accent" : "neutral"} />
                    {realName(d)
                      ? <span className="stack nowrap"><b style={{ fontWeight: 600 }}>{realName(d)}</b><small>{d.kind && d.kind !== realName(d) ? d.kind : d.hostname && d.hostname !== realName(d) ? d.hostname : ""}</small></span>
                      : <span className="stack nowrap"><span className="unnamed">{d.vendor ? `${d.vendor} device` : d.kind || "Unnamed device"}</span><small>No name found</small></span>}
                  </span>), addr: false },
                { key: "ip", label: "Address", value: (d) => d.ip || d.bt_address || d.bssid || "", addr: false, render: (d) => (
                  <span className="addrcell"><span className="stack mono"><span>{d.ip || d.bt_address || d.bssid || "—"}</span><small>{d.ip ? d.mac || "" : ""}</small></span>
                    {d.ip && <AddrMenu value={d.ip} kind="ip" />}</span>) },
                { key: "mac", label: "MAC", hidden: true, mono: true, value: (d) => d.mac || "" },
                { key: "hostname", label: "Host name", hidden: true, value: (d) => d.hostname || "" },
                { key: "vendor", label: "Vendor", value: (d) => d.vendor || "", render: (d) => d.vendor || <span className="muted">{d.mac && /^.[26AEae]/.test(d.mac) ? "Random address" : "—"}</span> },
                { key: "mediums", label: "Seen via", value: (d) => d.mediums.join(", ") },
                { key: "rssi", label: "Signal", value: (d) => d.rssi ?? "", render: (d) => <Bars rssi={d.rssi} /> },
                { key: "last_seen", label: "Last seen", value: (d) => d.last_seen, render: (d) => <span className="muted nowrap">{ago(d.last_seen)}</span> },
                { key: "first_seen", label: "First seen", hidden: true, value: (d) => d.first_seen, render: (d) => <span className="muted nowrap">{ago(d.first_seen)}</span> },
                { key: "status", label: "Status", value: (d) => (d.owned ? "Known" : d.is_new ? "New" : ""),
                  render: (d) => d.owned ? <Chip tone="accent" icon="shield">Known</Chip> : d.is_new ? <Chip tone="warn" title="Joined in the last hour, after the first discovery">New</Chip> : <span className="muted">—</span> },
              ]} />
          </div>
          {sel && <Inspector key={sel.id} d={sel} onChanged={load} onClose={() => setSelId(null)} toast={toast} go={go} />}
        </div>
      )}
    </div>
  );
}

function Inspector({ d, onChanged, onClose, toast, go }: { d: Device; onChanged: () => void; onClose: () => void;
  toast: (m: string, t?: "ok" | "bad") => void; go: (p: string) => void }) {
  const [name, setName] = useState(d.name || "");
  const ports = openPorts(d);
  const announced: string[] = Array.isArray(d.extra?.announced) ? d.extra.announced : [];
  const web = webPort(d);
  const saveName = () => { if (name.trim() !== (d.name || "")) act(() => patch(`/api/devices/${d.id}`, { name: name.trim() }), name.trim() ? "Name saved" : "Name removed"); };

  const act = async (fn: () => Promise<any>, ok?: string) => {
    try { const r = await fn(); if (ok) toast(ok); onChanged(); return r; } catch (e: any) { toast(e.message, "bad"); }
  };
  const scan = async () => {
    const r = await act(() => startJob("port_scan", { target: d.ip! }));
    if (r?.id) go(`jobs/${r.id}`);
  };

  return (
    <aside className="side card" aria-label="Device details" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <BackButton label="All devices" onClick={onClose} />
      <div className="row" style={{ gap: 12, alignItems: "flex-start" }}>
        <Tile icon={deviceIcon(d)} size={44} tone={d.owned ? "accent" : "neutral"} />
        <div style={{ flex: 1, minWidth: 0 }}>
          <input className="title-input" aria-label="Device name" value={name} placeholder={deviceName(d)} title="Click to rename"
            onChange={(e) => setName(e.target.value)} onBlur={saveName} onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); if (e.key === "Escape") setName(d.name || ""); }} />
          <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 2 }}>{[d.vendor, d.kind].filter(Boolean).join(" · ") || "Unknown type"}</div>
        </div>
        <button className="iconbtn" aria-label="Close details" title="Close" onClick={onClose}><Icon name="x" size={16} /></button>
      </div>

      <label className="check" title="A label for your own filtering; it changes nothing else">
        <input type="checkbox" checked={d.owned} onChange={(e) => act(() => patch(`/api/devices/${d.id}`, { owned: e.target.checked }), e.target.checked ? "Marked as known" : "No longer marked as known")} />
        <span>Known device</span>
      </label>

      {d.ip && (
        <div className="btngrid">
          <Btn kind="primary" icon="connect" onClick={() => go(`connect/${encodeURIComponent(d.ip!)}`)}>Connect</Btn>
          <Btn icon="investigate" onClick={() => go(`investigate/${encodeURIComponent(d.ip!)}`)}>Host dossier</Btn>
          <Btn icon="scan" onClick={scan}>Scan ports</Btn>
          {web && <Btn icon="external" onClick={() => act(() => post("/api/connect", { kind: "web", host: d.ip, port: web.port, scheme: web.scheme }), "Opened the web UI in your browser")}>Web UI :{web.port}</Btn>}
        </div>
      )}

      <div>
        <div className="label">Details</div>
        <dl className="kv">
          {d.ip && <><dt>IP address</dt><dd className="mono">{d.ip}</dd></>}
          {d.mac && <><dt>MAC</dt><dd className="mono">{d.mac}</dd></>}
          {d.hostname && <><dt>Hostname</dt><dd>{d.hostname}</dd></>}
          {d.bt_address && <><dt>Bluetooth</dt><dd className="mono">{d.bt_address}</dd></>}
          {d.bssid && <><dt>BSSID</dt><dd className="mono">{d.bssid}</dd></>}
          {d.extra?.auth && <><dt>Security</dt><dd>{d.extra.auth} · {d.extra.encryption}</dd></>}
          {d.extra?.channel && <><dt>Channel</dt><dd>{d.extra.channel} · {d.extra.band}</dd></>}
          {d.extra?.netbios?.workgroup && <><dt>Workgroup</dt><dd>{d.extra.netbios.workgroup}</dd></>}
          {d.extra?.lan_ip && <><dt>Also on LAN</dt><dd className="mono">{d.extra.lan_ip}</dd></>}
          {d.extra?.snmp?.description && <><dt>SNMP</dt><dd>{d.extra.snmp.description}</dd></>}
          <dt>Seen via</dt><dd>{d.mediums.join(", ")}</dd>
          <dt>First seen</dt><dd>{new Date(d.first_seen * 1000).toLocaleString()}</dd>
          <dt>Last seen</dt><dd>{new Date(d.last_seen * 1000).toLocaleString()}</dd>
        </dl>
      </div>

      {(ports.length > 0 || announced.length > 0) && (
        <div>
          <div className="label">Services</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {ports.map((p) => (
              <div key={`${p.protocol}${p.port}`} className="row"><span className="mono" style={{ width: 70 }}>{p.port}/{p.protocol}</span><span>{p.service}</span><span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{p.product}</span></div>
            ))}
            {announced.map((s) => <div key={s} className="muted">{s}</div>)}
          </div>
        </div>
      )}

      <div className="row" style={{ borderTop: "1px solid var(--border)", paddingTop: 16 }}>
        <Btn kind="danger" icon="trash" sm onClick={() => act(() => del(`/api/devices/${d.id}`), "Device removed").then(onClose)}>Forget device</Btn>
      </div>
    </aside>
  );
}
