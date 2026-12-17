import { useCallback, useEffect, useState } from "react";
import { ago, api, post } from "./api";
import { useApp } from "./App";
import { DataGrid, RowMenu } from "./grid";
import { Icon } from "./icons";
import { Btn, Chip, Signal, useDialog } from "./ui";

const PAIRED_CHANGED = "nt-bt-paired-changed";
/** GATT is Bluetooth LE only: Classic-only devices have no GATT services to explore. */
export const hasGatt = (type: string) => /LE/.test(type || "");

interface Paired { address: string; name: string; kind: string; type: string; present: string; state: string; connected: boolean | null;
  services: string; last_connected: string }

const STATE_TONE: Record<string, "ok" | "accent" | undefined> = { Connected: "ok", "In range": "accent", Available: "accent" };

/** Paired devices, read as soon as the Bluetooth page opens (no scan), with Rescan, Connect and Disconnect. */
export function BluetoothPanel() {
  const { toast, runTool } = useApp();
  const [pairing, setPairing] = useState(false);
  const [data, setData] = useState<{ radio: string | null; devices: Paired[]; time: number } | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState("");
  const load = useCallback(async () => {
    setLoading(true);
    try { setData(await api("/api/bluetooth/paired")); setErr(""); }
    catch (e: any) { setErr(e.message); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); addEventListener(PAIRED_CHANGED, load); return () => removeEventListener(PAIRED_CHANGED, load); }, [load]);
  const gatt = (address: string) => runTool("gatt_explorer", { address }, false);

  const act = async (d: Paired, what: "connect" | "disconnect") => {
    setBusy(d.address);
    try {
      const r = await post(`/api/bluetooth/${encodeURIComponent(d.address)}/${what}`, { le: d.type === "LE" });
      toast(`${what === "connect" ? "Connected" : "Disconnected"} ${d.name || d.address}${r.note ? `. ${r.note}` : ""}`);
      await load();
    } catch (e: any) { toast(e.message, "bad"); }
    finally { setBusy(""); }
  };
  const devices = data?.devices || [];
  const connected = devices.filter((d) => d.state === "Connected").length;

  return (
    <section className="card" aria-label="Paired Bluetooth devices">
      <div className="card-head wrap">
        <h2 className="row" style={{ gap: 8 }}>Paired with this PC
          {data && <span className="muted" style={{ fontWeight: 400, fontSize: "var(--fs-body)" }}>{devices.length} devices · {connected} connected{data.radio ? ` · ${data.radio}` : ""}</span>}</h2>
        <span className="row" style={{ gap: 8, marginLeft: "auto" }}>
          {data && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>Read {ago(data.time)}</span>}
          <Btn sm icon="refresh" onClick={load} disabled={loading}>{loading ? "Reading…" : "Rescan"}</Btn>
          <Btn sm kind="primary" icon="plus" onClick={() => setPairing(true)}>Pair new device</Btn>
        </span>
      </div>
      {err ? <div className="muted">{err}</div>
        : !data ? <div className="skeleton-list" aria-busy="true"><span className="skel" /><span className="skel" /></div>
        : !devices.length ? <div className="muted">No devices are paired with this PC{data.radio ? "" : ", and no Bluetooth radio was found. Turn Bluetooth on in Windows settings"}.</div>
        : <DataGrid id="bt-paired" rows={devices} rowKey={(d: Paired) => d.address} search={devices.length > 12} cols={[
          { key: "name", label: "Name", render: (d: Paired) => <span className="row" style={{ gap: 8, flexWrap: "nowrap" }}><Icon name={/audio|head|speaker/i.test(`${d.kind} ${d.services}`) ? "headphones" : "bluetooth"} size={16} />
            <span className="stack"><b className="nowrap" style={{ fontWeight: 600 }}>{d.name || "(no name)"}</b><small className="muted">{d.kind || "Bluetooth device"}</small></span></span> },
          { key: "state", label: "State", render: (d: Paired) => <Chip sm tone={STATE_TONE[d.state]}>{d.state}</Chip> },
          { key: "type", label: "Type" },
          { key: "services", label: "Services", render: (d: Paired) => <small>{d.services || "—"}</small> },
          { key: "address", label: "Address", addr: false, mono: true },
          { key: "last_connected", label: "Last connected", render: (d: Paired) => <small className="nowrap">{d.last_connected ? d.last_connected.replace(/\.\d+.*$/, "").replace("T", " ") : "—"}</small> },
          { key: "act", label: "", value: () => "", render: (d: Paired) => d.type === "LE" && d.present === "OK"
            // Windows does not say whether a paired LE device is connected right now, so both are offered
            ? <span className="row nowrap" style={{ gap: 8 }}>
                <Btn sm icon="connect" disabled={busy === d.address} onClick={() => act(d, "connect")}>Connect</Btn>
                <Btn sm icon="x" disabled={busy === d.address} onClick={() => act(d, "disconnect")}>Disconnect</Btn></span>
            : d.state === "Connected"
            ? <Btn sm icon="x" disabled={busy === d.address} onClick={() => act(d, "disconnect")}>{busy === d.address ? "Disconnecting…" : "Disconnect"}</Btn>
            : <Btn sm icon="connect" disabled={busy === d.address} onClick={() => act(d, "connect")} title={d.present === "OK" ? "Connect" : "Windows has not seen this device lately; it may be off or out of range"}>{busy === d.address ? "Connecting…" : "Connect"}</Btn> },
          { key: "menu", label: "", value: () => "", render: (d: Paired) => <RowMenu label={`Actions for ${d.name || d.address}`} head={d.name || d.address} items={[
            { icon: "connect", label: "Connect", onClick: () => act(d, "connect"), disabled: d.state === "Connected" || busy === d.address },
            { icon: "x", label: "Disconnect", onClick: () => act(d, "disconnect"), disabled: (d.state !== "Connected" && d.type !== "LE") || busy === d.address },
            { icon: "bluetooth", label: "Open in GATT explorer", onClick: () => gatt(d.address), disabled: !hasGatt(d.type), title: hasGatt(d.type) ? "Explore its services and characteristics" : "GATT is for Bluetooth LE devices; this one is Classic only" },
            { icon: "copy", label: "Copy address", onClick: () => { navigator.clipboard.writeText(d.address); toast("Address copied"); } },
          ]} /> },
        ]} />}
      {pairing && <PairDialog onClose={() => setPairing(false)} />}
    </section>
  );
}

interface Found { id: string; name: string; type: string; address: string; can_pair: boolean }

/** Search for devices in pairing mode and pair one, using Windows' own pairing. */
function PairDialog({ onClose }: { onClose: () => void }) {
  const { toast } = useApp();
  const [found, setFound] = useState<Found[] | null>(null);
  const [unnamed, setUnnamed] = useState(0);
  const [searching, setSearching] = useState(false);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [done, setDone] = useState<string[]>([]);
  const ref = useDialog(onClose, !busy);
  const search = async () => {
    setSearching(true); setErr("");
    try { const r = await api<{ devices: Found[]; unnamed: number }>("/api/bluetooth/discover?seconds=12"); setFound(r.devices); setUnnamed(r.unnamed); }
    catch (e: any) { setErr(e.message); } finally { setSearching(false); }
  };
  useEffect(() => { search(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const pair = async (d: Found) => {
    setBusy(d.id); setErr("");
    try {
      const r = await post("/api/bluetooth/pair", { id: d.id });
      setDone((x) => [...x, d.id]);
      toast(`Paired ${d.name}${r.note ? ` (${r.note.toLowerCase()})` : ""}`);
      dispatchEvent(new Event(PAIRED_CHANGED));
    } catch (e: any) { setErr(e.message); } finally { setBusy(""); }
  };
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="modal card" role="dialog" aria-modal="true" aria-labelledby="bt-pair-title" ref={ref} tabIndex={-1} style={{ width: "min(680px, 100%)" }}>
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h2 id="bt-pair-title" style={{ margin: 0, fontSize: "var(--fs-subtitle)" }}>Pair a new device</h2>
          <Btn sm icon="refresh" onClick={search} disabled={searching || !!busy}>{searching ? "Searching…" : "Search again"}</Btn>
        </div>
        <div className="muted">Put the device in pairing mode (usually hold its Bluetooth or power button until a light flashes), then press Pair.
          If Windows shows a code, check it matches the one on the device.</div>
        {err && <div className="banner bad" role="alert">{err}</div>}
        {searching && !found ? <div className="muted" role="status">Searching for about 12 seconds…</div>
          : found && !found.length ? <div className="muted">Nothing new found. Check the device is in pairing mode and close by, then Search again.</div>
          : found && <DataGrid id="bt-discover" rows={found} rowKey={(d: Found) => d.id} cols={[
            { key: "name", label: "Name", render: (d: Found) => <span className="row nowrap" style={{ gap: 8 }}><Icon name="bluetooth" size={16} /><b style={{ fontWeight: 600 }}>{d.name}</b></span> },
            { key: "type", label: "Type" },
            { key: "address", label: "Address", addr: false, mono: true },
            { key: "act", label: "", value: () => "", render: (d: Found) => done.includes(d.id) ? <Chip sm tone="ok" icon="check">Paired</Chip>
              : <Btn sm kind="primary" disabled={!!busy || !d.can_pair} title={d.can_pair ? "Pair with this PC" : "Windows says this device cannot be paired"} onClick={() => pair(d)}>{busy === d.id ? "Pairing…" : "Pair"}</Btn> },
          ]} />}
        {found && unnamed > 0 && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{unnamed} more devices nearby have no name and are not shown. Devices in pairing mode almost always send a name.</div>}
        <div className="row" style={{ justifyContent: "space-between", gap: 8 }}>
          <Btn kind="ghost" icon="external" onClick={() => post("/api/bluetooth/settings", {}).catch((e) => toast(e.message, "bad"))} title="For keyboards and devices that ask you to type a PIN">Windows Bluetooth settings</Btn>
          <Btn onClick={onClose} disabled={!!busy}>Close</Btn>
        </div>
      </div>
    </div>
  );
}

interface Ble { name: string; product: string; maker: string; address: string; rssi: string; rssi_dbm: number; lan: string; seen: string }

/** Bluetooth LE scan results, with a menu on each device (GATT explorer, copy address). */
export function BleView({ d, running }: { d: any; running: boolean }) {
  const { toast, runTool } = useApp();
  const rows: Ble[] = d?.devices || [];
  return (
    <DataGrid id="ble-scan" title="Nearby Bluetooth LE devices" rows={rows} rowKey={(r: Ble) => r.address} live={running && !!d?.live} search={rows.length > 12} cols={[
      { key: "name", label: "Name", render: (r: Ble) => <span className="stack"><b style={{ fontWeight: 600 }}>{r.name}</b>{r.product !== "—" && <small className="muted">{r.product}</small>}</span> },
      { key: "maker", label: "Maker" },
      { key: "rssi_dbm", label: "Signal", num: true, render: (r: Ble) => <Signal value={r.rssi_dbm} unit="dbm" ble /> },
      { key: "seen", label: "Seen with me", render: (r: Ble) => r.seen ? <Chip sm tone="warn">{r.seen}</Chip> : <span className="muted">—</span> },
      { key: "address", label: "Address", addr: false, mono: true },
      { key: "lan", label: "Also on LAN at" },
      { key: "act", label: "", value: () => "", render: (r: Ble) => (
        <span className="row nowrap" style={{ gap: 8 }}>
          <Btn sm icon="bluetooth" onClick={() => runTool("gatt_explorer", { address: r.address }, false)} title="Open the GATT explorer with this device filled in">GATT</Btn>
          <RowMenu label={`Actions for ${r.name}`} head={r.name} items={[
            { icon: "bluetooth", label: "Open in GATT explorer", onClick: () => runTool("gatt_explorer", { address: r.address }, false) },
            { icon: "copy", label: "Copy address", onClick: () => { navigator.clipboard.writeText(r.address); toast("Address copied"); } },
          ]} />
        </span>) },
    ]} />
  );
}
