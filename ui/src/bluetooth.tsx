import { useCallback, useEffect, useState } from "react";
import { ago, api, post } from "./api";
import { useApp } from "./App";
import { DataGrid } from "./grid";
import { Icon } from "./icons";
import { Btn, Chip } from "./ui";

interface Paired { address: string; name: string; kind: string; type: string; present: string; state: string; connected: boolean | null;
  services: string; last_connected: string }

const STATE_TONE: Record<string, "ok" | "accent" | undefined> = { Connected: "ok", "In range": "accent", Available: "accent" };

/** Paired devices, read as soon as the Bluetooth page opens (no scan), with Rescan, Connect and Disconnect. */
export function BluetoothPanel() {
  const { toast } = useApp();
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
  useEffect(() => { load(); }, [load]);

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
          {data && <span className="muted" style={{ fontWeight: 400, fontSize: 13 }}>{devices.length} devices · {connected} connected{data.radio ? ` · ${data.radio}` : ""}</span>}</h2>
        <span className="row" style={{ gap: 8, marginLeft: "auto" }}>
          {data && <span className="muted" style={{ fontSize: 12 }}>Read {ago(data.time)}</span>}
          <Btn sm icon="refresh" onClick={load} disabled={loading}>{loading ? "Reading…" : "Rescan"}</Btn>
        </span>
      </div>
      {err ? <div className="muted">{err}</div>
        : !data ? <div className="skeleton-list" aria-busy="true"><span className="skel" /><span className="skel" /></div>
        : !devices.length ? <div className="muted">No devices are paired with this PC{data.radio ? "" : ", and no Bluetooth radio was found. Turn Bluetooth on in Windows settings"}.</div>
        : <DataGrid id="bt-paired" rows={devices} rowKey={(d: Paired) => d.address} search={devices.length > 12} maxHeight={420} cols={[
          { key: "name", label: "Name", render: (d: Paired) => <span className="row" style={{ gap: 8, flexWrap: "nowrap" }}><Icon name={/audio|head|speaker/i.test(`${d.kind} ${d.services}`) ? "headphones" : "bluetooth"} size={15} />
            <span className="stack"><b className="nowrap" style={{ fontWeight: 600 }}>{d.name || "(no name)"}</b><small className="muted">{d.kind || "Bluetooth device"}</small></span></span> },
          { key: "state", label: "State", render: (d: Paired) => <Chip sm tone={STATE_TONE[d.state]}>{d.state}</Chip> },
          { key: "type", label: "Type" },
          { key: "services", label: "Services", render: (d: Paired) => <small>{d.services || "—"}</small> },
          { key: "address", label: "Address", addr: false, mono: true },
          { key: "last_connected", label: "Last connected", render: (d: Paired) => <small className="nowrap">{d.last_connected ? d.last_connected.replace(/\.\d+.*$/, "").replace("T", " ") : "—"}</small> },
          { key: "act", label: "", value: () => "", render: (d: Paired) => d.type === "LE" && d.present === "OK"
            // Windows does not say whether a paired LE device is connected right now, so both are offered
            ? <span className="row nowrap" style={{ gap: 6 }}>
                <Btn sm icon="connect" disabled={busy === d.address} onClick={() => act(d, "connect")}>Connect</Btn>
                <Btn sm icon="x" disabled={busy === d.address} onClick={() => act(d, "disconnect")}>Disconnect</Btn></span>
            : d.state === "Connected"
            ? <Btn sm icon="x" disabled={busy === d.address} onClick={() => act(d, "disconnect")}>{busy === d.address ? "Disconnecting…" : "Disconnect"}</Btn>
            : <Btn sm icon="connect" disabled={busy === d.address} onClick={() => act(d, "connect")} title={d.present === "OK" ? "Connect" : "Windows has not seen this device lately; it may be off or out of range"}>{busy === d.address ? "Connecting…" : "Connect"}</Btn> },
        ]} />}
    </section>
  );
}
