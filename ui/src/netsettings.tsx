import { ReactNode } from "react";
import { useApp } from "./App";
import { AddrMenu } from "./grid";
import { Icon } from "./icons";
import { Btn, Chip, Signal, Tile } from "./ui";

/** The connection summary at the top of Network settings: the few things people open it for (address, gateway,
 *  DNS servers and, on Wi-Fi, the network and access point), with the adapter details in a quieter line below.
 *  Every other table of the tool sits in collapsible sections underneath. */
export function NetSettingsView({ d }: { d: any }) {
  const { runTool } = useApp();
  if (!d) return null;
  if (!d.connected) {
    return (
      <section className="netsum">
        <div className="netsum-head">
          <Tile icon="alert" size={40} tone="warn" />
          <div className="grow"><h3>Not connected</h3><p>No network adapter has an address and a route out. The tables below show every adapter.</p></div>
        </div>
      </section>
    );
  }
  const w = d.wifi;
  const ip = (d.ipv4 || [])[0] as string | undefined;
  const ipOnly = ip ? ip.split("/")[0] : "";
  const quick = (action: string) => runTool("network_settings", { action }, true);
  const details: [string, ReactNode][] = [
    ["Hardware", d.hardware || "—"],
    ["MAC address", d.mac ? <span className="mono">{d.mac}</span> : "—"],
    ["Link speed", d.speed || "—"],
    ...(d.suffix ? [["DNS suffix", <span className="mono">{d.suffix}</span>] as [string, ReactNode]] : []),
    ...(d.ipv6?.length ? [["IPv6", <span className="mono">{d.ipv6.join(", ")}</span>] as [string, ReactNode]] : []),
    ...(w ? [
      ["Security", [w.auth, w.cipher].filter(Boolean).join(" · ") || "—"] as [string, ReactNode],
      ["Radio and rate", [w.radio, w.rx_mbps && `${w.rx_mbps} / ${w.tx_mbps} Mbps`].filter(Boolean).join(" · ") || "—"] as [string, ReactNode],
    ] : []),
  ];
  return (
    <section className="netsum" aria-label="Current connection">
      <div className="netsum-head">
        <Tile icon={d.type === "Wi-Fi" ? "wifi" : d.type === "VPN" ? "lock" : "lan"} size={40} tone="accent" />
        <div className="grow">
          <h3>{w ? <>Connected to <span className="netsum-ssid">{w.ssid}</span></> : `Connected by ${d.type}`}</h3>
          <p>{[d.type, d.adapter !== d.type && d.adapter, d.addressing && `${d.addressing} address`].filter(Boolean).join(" · ")}</p>
        </div>
        <Chip tone="ok" icon="check">Connected</Chip>
        <span className="row netsum-actions">
          <Btn sm icon="refresh" onClick={() => quick("flush_dns")} title="Clear this PC's DNS cache (ipconfig /flushdns)">Flush DNS</Btn>
          <Btn sm icon="refresh" onClick={() => quick("renew")} title="Ask the DHCP server for a fresh lease (ipconfig /renew)">Renew DHCP</Btn>
        </span>
      </div>

      <div className="netsum-grid">
        <Stat label="IP address" sub={d.mask ? `Mask ${d.mask}` : undefined} addr={ipOnly}>{ip || "None"}</Stat>
        <Stat label="Default gateway" sub={d.gateway6 ? `IPv6 ${d.gateway6}` : undefined} addr={d.gateway}>{d.gateway || "None"}</Stat>
        <Stat label="DNS servers" addr={d.dns?.length === 1 ? d.dns[0] : undefined}>
          {d.dns?.length ? <span className="netsum-list">{d.dns.slice(0, 4).map((s: string) => <span key={s} className="row" style={{ gap: 4 }}>{s}{d.dns.length > 1 && <AddrMenu value={s} kind="ip" />}</span>)}</span> : "None"}
        </Stat>
        {w ? (
          <Stat label="Access point" sub={[w.band, w.channel && `channel ${w.channel}`].filter(Boolean).join(" · ") || undefined}>
            <span className="netsum-list">
              <span className="row" style={{ gap: 4 }}>{w.bssid || "—"}{w.bssid && <AddrMenu value={w.bssid} kind="mac" />}</span>
              {w.signal_pct != null && <span className="netsum-signal"><Signal value={w.signal_pct} unit="pct" /> <span className="muted">signal</span></span>}
            </span>
          </Stat>
        ) : (
          <Stat label="Link" sub={d.hardware || undefined}>{d.speed || d.type}</Stat>
        )}
      </div>

      <dl className="netsum-details">
        {details.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
      </dl>

      {d.others?.length > 0 && (
        <div className="netsum-others">
          <span className="muted">Also active</span>
          {d.others.map((o: any) => <span key={o.name} className="chip sm" title={o.type}><Icon name={o.type === "Wi-Fi" ? "wifi" : o.type === "VPN" ? "lock" : "lan"} size={12} />{o.name} <span className="mono">{o.ip}</span></span>)}
        </div>
      )}
    </section>
  );
}

function Stat({ label, sub, addr, children }: { label: string; sub?: string; addr?: string; children: ReactNode }) {
  return (
    <div className="netsum-stat">
      <div className="netsum-label">{label}</div>
      <div className="netsum-value mono">{children}{addr && <AddrMenu value={addr} kind="ip" />}</div>
      {sub && <div className="netsum-sub mono">{sub}</div>}
    </div>
  );
}
