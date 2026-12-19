import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, del, Device, onEvent, patch, post } from "../api";
import { useApp } from "../App";
import { Skeleton } from "../shell";
import { ctxMenu } from "../menu";
import { SettingGroup, SettingRow } from "../settingsui";
import { Btn, deviceIcon, deviceName, Segmented } from "../ui";

interface Net { id: number; kind: "subnet" | "ssid"; value: string; label: string }

/**
 * Saved networks and known devices, shown under Settings > Networks (it used to be its own "My networks" page).
 * Labels only: nothing here limits what a tool can scan or connect to.
 */
export function NetworksSettings() {
  const { toast, status, go, network, runTool } = useApp();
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
  const remove = async (n: Net) => { await del(`/api/networks/${n.id}`); load(); };
  const forget = async (d: Device) => { await patch(`/api/devices/${d.id}`, { owned: false }); load(); };
  const submit = (e: FormEvent) => { e.preventDefault(); if (value.trim()) add(kind, value.trim(), label); };
  const openDevice = (d: Device) => go(`devices/${encodeURIComponent(d.ip || d.mac || deviceName(d))}`);

  if (!data) return <Skeleton rows={4} />;
  const have = new Set(data.networks.map((n) => n.value));
  const suggestions = (status?.interfaces || []).filter((i: any) => i.subnet && !have.has(i.subnet) && !i.ip.startsWith("127."));

  return (
    <>
      <SettingGroup title="Active network">
        <SettingRow icon="subnet" title="Default target" desc="Tools and Overview use this network unless you type another. The top bar and status bar can switch it too."
          control={network.options.length ? (
            <select className="input" value={network.value} onChange={(e) => network.set(e.target.value)} aria-label="Active network" style={{ minWidth: 220 }}>
              {network.options.map((o) => <option key={o.value} value={o.value}>{o.value} · {o.label}</option>)}
            </select>) : <span className="muted">No networks yet</span>} />
      </SettingGroup>

      <SettingGroup title={`Saved networks (${data.networks.length})`}>
        {suggestions.map((s: any) => (
          <SettingRow key={s.subnet} icon="lan" title={<>This PC is on <span className="mono">{s.subnet}</span></>} desc={`${s.name} · save it so discovery offers it first`}
            control={<Btn sm kind="primary" icon="plus" onClick={() => add("subnet", s.subnet, s.name)}>Save</Btn>} />
        ))}
        {data.networks.map((n) => (
          <SettingRow key={n.id} icon={n.kind === "ssid" ? "wifi" : "lan"} title={<span className="mono">{n.value}</span>}
            desc={`${n.kind === "ssid" ? "Wi-Fi network" : "Subnet"}${n.label ? ` · ${n.label}` : ""}`}
            onContextMenu={ctxMenu(() => ({ label: `${n.value} options`, head: n.value, items: [
              ...(n.kind === "subnet" ? [{ icon: "check", label: "Make active network", onClick: () => network.set(n.value) },
                { icon: "discover", label: "Discover devices here", onClick: () => runTool("lan_discovery", { network: n.value }, true) }] : []),
              { icon: "copy", label: "Copy", onClick: () => navigator.clipboard?.writeText(n.value) },
              "-", { icon: "trash", label: "Remove", onClick: () => remove(n) },
            ] })).onContextMenu}
            control={<Btn sm kind="ghost" icon="trash" onClick={() => remove(n)}>Remove</Btn>} />
        ))}
        {data.networks.length === 0 && suggestions.length === 0 &&
          <SettingRow icon="info" title="No saved networks" desc="Save the subnets you use often so discovery defaults to them." />}
        <SettingRow icon="plus" title="Add a network" desc="A subnet such as 192.168.1.0/24, or a Wi-Fi name" defaultOpen={data.networks.length === 0}>
          <form onSubmit={submit} className="col" style={{ gap: 12 }}>
            <div style={{ alignSelf: "flex-start" }}><Segmented value={kind} onChange={(v) => setKind(v as any)} items={[{ value: "subnet", label: "Subnet" }, { value: "ssid", label: "Wi-Fi name" }]} /></div>
            <div className="row">
              <input className="input mono" aria-label="Value" placeholder={kind === "subnet" ? "192.168.1.0/24" : "MyHomeWiFi"} value={value} onChange={(e) => setValue(e.target.value)} />
              <input className="input" aria-label="Label" placeholder="Label (optional)" value={label} onChange={(e) => setLabel(e.target.value)} />
              <Btn type="submit" kind={value.trim() ? "primary" : "secondary"} icon="plus" disabled={!value.trim()}>Add</Btn>
            </div>
          </form>
        </SettingRow>
      </SettingGroup>

      <SettingGroup title={`Known devices (${data.owned_devices.length})`}>
        {data.owned_devices.length === 0 &&
          <SettingRow icon="shield" title="No known devices yet" desc="Right-click a device on the Devices page and choose “Mark as known”."
            control={<Btn sm onClick={() => go("devices")}>Open Devices</Btn>} />}
        {data.owned_devices.map((d) => (
          <SettingRow key={d.id} icon={deviceIcon(d)} title={deviceName(d)} desc={<span className="mono">{d.ip || d.bt_address || d.bssid}</span>}
            onContextMenu={ctxMenu(() => ({ label: `${deviceName(d)} options`, head: deviceName(d), items: [
              { icon: "arrow", label: "Open", onClick: () => openDevice(d) },
              ...(d.ip ? [{ icon: "connect", label: "Connect", onClick: () => go(`connect/${encodeURIComponent(d.ip!)}`) },
                { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(d.ip!)}`) }] : []),
              "-", { icon: "x", label: "Remove Known label", onClick: () => forget(d) },
            ] })).onContextMenu}
            control={<span className="row" style={{ gap: 8 }}>
              <Btn sm onClick={() => openDevice(d)}>Open</Btn>
              <Btn sm kind="ghost" onClick={() => forget(d)}>Remove label</Btn></span>} />
        ))}
      </SettingGroup>
    </>
  );
}

export default NetworksSettings;
