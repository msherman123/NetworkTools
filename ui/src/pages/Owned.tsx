import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, del, Device, onEvent, patch, post } from "../api";
import { useApp } from "../App";
import { Skeleton } from "../shell";
import { Btn, Chip, deviceIcon, deviceName, PageHead, Segmented, Tile } from "../ui";

interface Net { id: number; kind: "subnet" | "ssid"; value: string; label: string }

export default function Owned() {
  const { toast, status, go } = useApp();
  const [data, setData] = useState<{ networks: Net[]; owned_devices: Device[] } | null>(null);
  const [kind, setKind] = useState<"subnet" | "ssid">("subnet");
  const [value, setValue] = useState("");
  const [label, setLabel] = useState("");

  const load = useCallback(() => { api("/api/networks").then(setData).catch(() => {}); }, []);
  useEffect(() => { load(); return onEvent((m) => { if (m.type === "devices_changed") load(); }); }, [load]);

  const add = async (k: "subnet" | "ssid", v: string, l: string) => {
    try { await post("/api/networks", { kind: k, value: v, label: l }); toast(`Saved ${v}`); setValue(""); setLabel(""); load(); }
    catch (e: any) { toast(e.message, "bad"); }
  };
  const submit = (e: FormEvent) => { e.preventDefault(); if (value.trim()) add(kind, value.trim(), label); };

  if (!data) return <Skeleton rows={4} />;
  const have = new Set(data.networks.map((n) => n.value));
  const suggestions = (status?.interfaces || []).filter((i: any) => i.subnet && !have.has(i.subnet) && !i.ip.startsWith("127."));

  return (
    <div className="page">
      <PageHead title="My networks" sub="Optional labels for organising results. Saved subnets are offered as the default for discovery. Nothing here limits what any tool can scan or connect to." />

      <div className="grid g2">
        <section className="card">
          <div className="card-head"><h2>Saved networks</h2><Chip>{data.networks.length}</Chip></div>
          {suggestions.length > 0 && (
            <div className="banner accent" style={{ marginBottom: 14 }}>
              <span className="grow">This PC is on {suggestions.map((s: any) => s.subnet).join(", ")}. Save it?</span>
              {suggestions.map((s: any) => <Btn key={s.subnet} sm icon="plus" onClick={() => add("subnet", s.subnet, s.name)}>Add {s.subnet}</Btn>)}
            </div>
          )}
          {data.networks.length === 0 && <div className="muted" style={{ marginBottom: 14 }}>No saved networks. Save the subnets you use often so discovery defaults to them.</div>}
          {data.networks.map((n) => (
            <div key={n.id} className="row" style={{ padding: "10px 0", borderTop: "1px solid var(--border)", gap: 12 }}>
              <Tile icon={n.kind === "ssid" ? "wifi" : "lan"} size={30} tone="accent" />
              <div style={{ flex: 1 }}><div className="mono" style={{ fontWeight: 600 }}>{n.value}</div><div className="muted" style={{ fontSize: 12 }}>{n.kind === "ssid" ? "Wi-Fi network" : "Subnet"}{n.label ? ` · ${n.label}` : ""}</div></div>
              <Btn sm kind="ghost" icon="trash" title="Remove" onClick={async () => { await del(`/api/networks/${n.id}`); load(); }}>Remove</Btn>
            </div>
          ))}
          <form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--border)" }}>
            <div style={{ alignSelf: "flex-start" }}><Segmented value={kind} onChange={(v) => setKind(v as any)} items={[{ value: "subnet", label: "Subnet" }, { value: "ssid", label: "Wi-Fi name" }]} /></div>
            <div className="row">
              <input className="input mono" aria-label="Value" placeholder={kind === "subnet" ? "192.168.1.0/24" : "MyHomeWiFi"} value={value} onChange={(e) => setValue(e.target.value)} />
              <input className="input" aria-label="Label" placeholder="Label (optional)" value={label} onChange={(e) => setLabel(e.target.value)} />
              <Btn type="submit" kind={value.trim() ? "primary" : "secondary"} icon="plus" disabled={!value.trim()}>Add</Btn>
            </div>
          </form>
        </section>

        <section className="card">
          <div className="card-head"><h2>Devices labelled as mine</h2><a href="#/devices">Label more on Devices</a></div>
          {data.owned_devices.length === 0 && <div className="muted">No devices labelled yet. Open a device on the Devices page and choose “Label as mine”.</div>}
          {data.owned_devices.map((d) => (
            <div key={d.id} className="row" style={{ padding: "10px 0", borderTop: "1px solid var(--border)", gap: 12 }}>
              <Tile icon={deviceIcon(d)} size={30} tone="accent" />
              <button type="button" onClick={() => go(`devices/${encodeURIComponent(d.ip || d.mac || deviceName(d))}`)} style={{ flex: 1, textAlign: "left", background: "none", border: 0, color: "var(--text)", cursor: "pointer", padding: 0 }}>
                <div style={{ fontWeight: 600 }}>{deviceName(d)}</div><div className="muted mono" style={{ fontSize: 12 }}>{d.ip || d.bt_address || d.bssid}</div>
              </button>
              <Btn sm kind="ghost" onClick={async () => { await patch(`/api/devices/${d.id}`, { owned: false }); load(); }}>Remove label</Btn>
            </div>
          ))}
        </section>
      </div>
    </div>
  );
}
