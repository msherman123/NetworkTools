import { useState } from "react";
import { size } from "./capture";
import { DataGrid } from "./grid";
import { Chip } from "./ui";

const TABS: [string, string][] = [["interfaces", "Interfaces"], ["neighbors", "Neighbors"], ["vlans", "VLANs"], ["macs", "MAC table"],
  ["arp", "ARP"], ["ip_addresses", "IP addresses"], ["custom", "Custom walk"]];

export function SnmpView({ d }: { d: any }) {
  const tabs = TABS.filter(([k]) => Array.isArray(d[k]) && (k !== "custom" || d.custom_oid));
  const [tab, setTab] = useState(tabs[0]?.[0] || "interfaces");
  const s = d.system;
  const ifs = d.interfaces || [];
  const up = ifs.filter((i: any) => i.oper === "up").length;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="statrow">
        <div><b>{s.name || d.host}</b><small>{s.location || "no location set"}</small></div>
        <div><b>{s.uptime || "—"}</b><small>uptime</small></div>
        {d.interfaces && <div><b>{up} / {ifs.length}</b><small>interfaces up</small></div>}
        {d.neighbors && <div><b>{d.neighbors.length}</b><small>LLDP/CDP neighbors</small></div>}
        {d.vlans && <div><b>{d.vlans.length}</b><small>VLANs</small></div>}
        {d.macs && <div><b>{d.macs.length}</b><small>MAC addresses learned</small></div>}
      </div>
      {s.description && <div className="muted mono" style={{ fontSize: 12, whiteSpace: "pre-wrap" }}>{s.description}</div>}
      <div className="tabs" role="tablist">
        {tabs.map(([k, label]) => <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{label} <span className="muted">{d[k].length}</span></button>)}
      </div>
      {tab === "interfaces" && <DataGrid id="snmp-interfaces" rows={ifs} search rowKey={(i: any) => i.index} maxHeight={600} cols={[
        { key: "index", label: "#", mono: true, num: true },
        { key: "name", label: "Name", render: (i: any) => <b style={{ fontWeight: 600 }}>{i.name}</b> },
        { key: "alias", label: "Description", value: (i: any) => i.alias || (i.description !== i.name ? i.description : ""), render: (i: any) => i.alias || <span className="muted">{i.description !== i.name ? i.description : ""}</span> },
        { key: "type", label: "Type" },
        { key: "oper", label: "Status", value: (i: any) => (i.admin === "down" ? "shut" : i.oper || "?"), render: (i: any) => i.admin === "down" ? <Chip sm>shut</Chip> : i.oper === "up" ? <Chip sm tone="ok">up</Chip> : <Chip sm tone="bad">{i.oper || "?"}</Chip> },
        { key: "speed_mbps", label: "Speed", num: true, render: (i: any) => i.speed_mbps ? (i.speed_mbps >= 1000 ? `${i.speed_mbps / 1000} G` : `${i.speed_mbps} M`) : "—" },
        { key: "in_octets", label: "In", num: true, render: (i: any) => (i.in_octets != null ? size(i.in_octets) : "—") },
        { key: "out_octets", label: "Out", num: true, render: (i: any) => (i.out_octets != null ? size(i.out_octets) : "—") },
        { key: "errors", label: "Errors", num: true, value: (i: any) => (i.in_errors || 0) + (i.out_errors || 0) || "" },
        { key: "mac", label: "MAC", addr: "mac" },
      ]} />}
      {tab === "neighbors" && <DataGrid id="snmp-neighbors" rows={d.neighbors} search maxHeight={600}
        empty="No LLDP or CDP neighbors (or the device does not expose LLDP-MIB / CISCO-CDP-MIB)." cols={[
        { key: "local_port", label: "Local port" },
        { key: "neighbor", label: "Neighbor", render: (x: any) => <span className="stack"><b style={{ fontWeight: 600 }}>{x.neighbor}</b><small>{x.capabilities}</small></span> },
        { key: "neighbor_port", label: "Their port", render: (x: any) => <span className="stack">{x.neighbor_port}<small>{x.port_desc}</small></span> },
        { key: "address", label: "Address", addr: "ip" },
        { key: "platform", label: "Platform" },
        { key: "protocol", label: "Via", render: (x: any) => <Chip sm>{x.protocol}</Chip> },
      ]} />}
      {tab === "vlans" && <DataGrid id="snmp-vlans" rows={d.vlans} search maxHeight={600} cols={[
        { key: "vlan", label: "VLAN", mono: true, num: true }, { key: "name", label: "Name" }, { key: "port_count", label: "Access ports", num: true },
        { key: "ports", label: "Ports", value: (v: any) => v.untagged_ports.join(", ") },
      ]} />}
      {tab === "macs" && <DataGrid id="snmp-macs" rows={d.macs} search maxHeight={600}
        empty="No MAC table. Cisco switches keep one per VLAN: use the community as community@VLAN (for example public@10)." cols={[
        { key: "mac", label: "MAC", addr: "mac" }, { key: "vendor", label: "Maker" }, { key: "vlan", label: "VLAN", mono: true }, { key: "port", label: "Port" },
      ]} />}
      {tab === "arp" && <DataGrid id="snmp-arp" rows={d.arp} search maxHeight={600} cols={[
        { key: "ip", label: "IP", addr: "ip" }, { key: "mac", label: "MAC", addr: "mac" }, { key: "interface", label: "Interface" }, { key: "type", label: "Type" },
      ]} />}
      {tab === "ip_addresses" && <DataGrid id="snmp-ips" rows={d.ip_addresses} search maxHeight={600} cols={[
        { key: "ip", label: "IP", addr: "ip" }, { key: "mask", label: "Mask", mono: true, addr: false },
        { key: "if_index", label: "Interface", value: (x: any) => ifs.find((i: any) => i.index === x.if_index)?.name || x.if_index },
      ]} />}
      {tab === "custom" && <DataGrid id="snmp-custom" rows={d.custom} search maxHeight={600} cols={[
        { key: "oid", label: "OID", mono: true }, { key: "value", label: "Value", mono: true, value: (x: any) => String(x.value) },
      ]} />}
    </div>
  );
}

export function NeighborsView({ d }: { d: any }) {
  if (!d.neighbors.length) return <div className="muted">{d.live ? "Listening… switches announce every 30 to 60 seconds." : "Nothing heard."}</div>;
  return (
    <div className="cards">
      {d.neighbors.map((n: any, i: number) => (
        <section key={i} className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="row" style={{ gap: 8 }}><Chip tone="accent">{n.protocol}</Chip><b style={{ fontSize: 16 }}>{n.name || n.chassis_id}</b></div>
          <dl className="kv">
            <dt>Port</dt><dd><b>{n.port_desc || n.port_id}</b>{n.port_desc && n.port_id !== n.port_desc ? <span className="muted"> ({n.port_id})</span> : null}</dd>
            <dt>VLAN</dt><dd>{n.vlan ?? "—"}{n.voice_vlan ? ` · voice ${n.voice_vlan}` : ""}</dd>
            <dt>Address</dt><dd className="mono">{[...(n.addresses || []), ...(n.mgmt_addresses || [])].filter((v, j, a) => a.indexOf(v) === j).join(", ") || "—"}</dd>
            <dt>Model</dt><dd>{n.platform || (n.description || "").split("\n")[0] || "—"}</dd>
            {n.capabilities?.length > 0 && <><dt>Role</dt><dd>{n.capabilities.join(", ")}</dd></>}
            {n.vtp_domain && <><dt>VTP</dt><dd>{n.vtp_domain}</dd></>}
            {n.duplex && <><dt>Duplex</dt><dd>{n.duplex}</dd></>}
            <dt>Switch MAC</dt><dd className="mono">{n.chassis_id || n.source_mac}</dd>
          </dl>
        </section>
      ))}
    </div>
  );
}
