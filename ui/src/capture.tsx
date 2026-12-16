import { useState } from "react";
import { del, post } from "./api";
import { ConfirmDialog } from "./manage";
import { useApp } from "./App";
import { AddrMenu, DataGrid } from "./grid";
import { Btn, Chip, Tabs, firstTab } from "./ui";
import { Icon } from "./icons";

export function size(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  const u = ["bytes", "KB", "MB", "GB"];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return i === 0 ? `${v} bytes` : `${v.toFixed(1)} ${u[i]}`;
}

const ep = (ip: string, port: number | null) => (port ? (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`) : ip);

/** Live counters while a capture runs. */
export function CaptureLive({ live }: { live: any }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="statrow">
        <div><b>{live.packets.toLocaleString()}</b><small>packets so far</small></div>
        <div><b>{size(live.bytes)}</b><small>captured</small></div>
      </div>
      {live.top.length > 0 && (
        <div>
          <DataGrid id="capture-live" title="Busiest conversations so far" rows={live.top} cols={[
            { key: "process", label: "Program" }, { key: "app", label: "Protocol", value: (c: any) => c.app || c.proto },
            { key: "a", label: "Endpoint A", mono: true, value: (c: any) => ep(c.a, c.a_port), render: (c: any) => <span className="addrcell">{ep(c.a, c.a_port)}<AddrMenu value={c.a} /></span> },
            { key: "b", label: "Endpoint B", mono: true, value: (c: any) => ep(c.b, c.b_port), render: (c: any) => <span className="addrcell">{ep(c.b, c.b_port)}{c.names[0] ? <small className="muted"> · {c.names[0]}</small> : null}<AddrMenu value={c.b} /></span> },
            { key: "bytes", label: "Bytes", num: true, render: (c: any) => size(c.bytes) },
          ]} />
        </div>
      )}
    </div>
  );
}

function Timeline({ points }: { points: [number, number, number][] }) {
  if (points.length < 2) return null;
  const W = 600, H = 80, maxT = points[points.length - 1][0] || 1, maxP = Math.max(...points.map((p) => p[1]), 1);
  const bw = Math.max(1, W / (maxT + 1) - 1);
  return (
    <div>
      <div className="label">Packets per second · peak {maxP.toLocaleString()}</div>
      <svg className="chart" viewBox={`0 0 ${W} ${H + 14}`} preserveAspectRatio="none" role="img" aria-label="Packets per second over the capture">
        {points.map(([t, n]) => <rect key={t} className="b" x={(t / (maxT + 1)) * W} y={H - (n / maxP) * H} width={bw} height={(n / maxP) * H}><title>{`${t}s: ${n} packets`}</title></rect>)}
        <line className="axis" x1={0} x2={W} y1={H} y2={H} />
        <text x={0} y={H + 12}>0 s</text><text x={W} y={H + 12} textAnchor="end">{maxT} s</text>
      </svg>
    </div>
  );
}

const TABS = ["Conversations", "Programs", "Protocols", "Endpoints", "DNS", "DHCP", "Clear-text logins"] as const;

/** Results of a finished capture: summary, save/open, and tabs for each view. */
export function CaptureView({ r, jobId }: { r: any; jobId: string }) {
  const { toast } = useApp();
  const [tab, setTab] = useState<(typeof TABS)[number]>(() => (firstTab("capture", [...TABS]) as (typeof TABS)[number]) || "Conversations");
  const [confirmDel, setConfirmDel] = useState(false);
  const [deleted, setDeleted] = useState(false);

  const save = async () => {
    try {
      const token = document.querySelector<HTMLMetaElement>('meta[name="nt-token"]')?.content ?? "";
      const res = await fetch(`/api/captures/${jobId}/file`, { headers: { "X-NT-Token": token } });
      if (!res.ok) throw new Error("The capture file no longer exists");
      const blob = await res.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `capture-${new Date((r.start || Date.now() / 1000) * 1000).toISOString().slice(0, 19).replace(/[:T]/g, "-")}.${r.process_filter ? "pcap" : "pcapng"}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    } catch (e: any) { toast(e.message, "bad"); }
  };
  const open = (how: string) => post(`/api/captures/${jobId}/open`, { with: how }).catch((e) => toast(e.message, "bad"));

  const protoMax = Math.max(...r.protocols.map((p: any) => p.bytes), 1);
  const counts: Record<string, number> = { Conversations: r.conversation_count, Programs: r.processes.length, Protocols: r.protocols.length,
    Endpoints: r.endpoints.length, DNS: r.dns.length, DHCP: r.dhcp.length, "Clear-text logins": (r.cleartext || []).length };
  const creds: any[] = r.cleartext || [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="statrow">
        <div><b>{r.packets.toLocaleString()}</b><small>packets</small></div>
        <div><b>{size(r.bytes)}</b><small>on the wire</small></div>
        <div><b>{r.duration.toFixed(1)} s</b><small>duration</small></div>
        <div><b>{r.conversation_count.toLocaleString()}</b><small>conversations</small></div>
        <div><b>{r.processes.filter((p: any) => p.pid).length}</b><small>programs on this PC</small></div>
      </div>
      <div className="row wrap" style={{ gap: 8 }}>
        {r.engine && <Chip>{r.engine}</Chip>}
        {r.filter && <Chip icon="search">Filter: <span className="mono">{r.filter}</span></Chip>}
        {r.process_filter && <Chip tone="accent">Only {r.process_filter} ({r.packets_kept} packets saved)</Chip>}
        <span style={{ marginLeft: "auto" }} className="row">
          {!r.opened_file && <Btn sm icon="download" onClick={save}>Save pcap</Btn>}
          <Btn sm icon="external" onClick={() => open("wireshark")}>Open in Wireshark</Btn>
          <Btn sm icon="folder" onClick={() => open("folder")} disabled={deleted}>Show file</Btn>
          {!r.opened_file && <Btn sm kind="ghost" icon="trash" onClick={() => setConfirmDel(true)} disabled={deleted} title="Delete the saved capture file">{deleted ? "File deleted" : "Delete file"}</Btn>}
        </span>
      </div>
      {confirmDel && <ConfirmDialog title="Delete this capture file?" confirm="Delete file" onClose={() => setConfirmDel(false)}
        onConfirm={async () => { await del(`/api/captures/${jobId}/file`); setDeleted(true); toast("Capture file deleted"); }}>
        The packets saved on disk are removed. The summary on this page stays in the run history. Save a copy first if you may need it in Wireshark.
      </ConfirmDialog>}
      {r.opened_file && <div className="muted" style={{ fontSize: 12.5 }}>Opened from <span className="mono">{r.file}</span>{r.truncated ? ` · first ${r.packets.toLocaleString()} packets` : ""}</div>}
      {creds.length > 0 && <div className="alertstrip warn" role="note"><Icon name="alert" size={15} />
        <span><b>{creds.length} login{creds.length === 1 ? "" : "s"} or secret{creds.length === 1 ? "" : "s"} sent without encryption.</b> Anyone on the path can read these. <button className="linkbtn" onClick={() => setTab("Clear-text logins")}>Show them</button></span></div>}
      <Timeline points={r.timeline} />
      <Tabs label="Capture results" reorderKey="capture" className="" value={tab} onChange={(t) => setTab(t as (typeof TABS)[number])}
        items={TABS.map((t) => ({ id: t, label: t, count: counts[t] }))} />
      {tab === "Conversations" && <DataGrid id="cap-conv" rows={r.conversations} search maxHeight={560} pageSize={1000} empty="Nothing of this kind was captured." cols={[
        { key: "process", label: "Program", render: (c: any) => c.process ? <span className="stack"><b style={{ fontWeight: 600 }}>{c.process}</b><small>PID {c.pid}</small></span> : <span className="muted">—</span> },
        { key: "app", label: "Protocol", value: (c: any) => c.app || c.proto, render: (c: any) => <span className="nowrap">{c.app || c.proto}{c.app && c.app !== c.proto ? <small className="muted"> · {c.proto}</small> : null}{c.reset && <> <Chip sm tone="warn">reset</Chip></>}</span> },
        { key: "a", label: "Endpoint A", mono: true, value: (c: any) => ep(c.a, c.a_port), render: (c: any) => <span className="addrcell nowrap">{ep(c.a, c.a_port)}<AddrMenu value={c.a} /></span> },
        { key: "b", label: "Endpoint B", mono: true, value: (c: any) => ep(c.b, c.b_port), render: (c: any) => <span className="addrcell nowrap">{ep(c.b, c.b_port)}<AddrMenu value={c.b} /></span> },
        { key: "names", label: "Server name", mono: true, value: (c: any) => c.names.join(", ") },
        { key: "packets", label: "Packets", num: true, render: (c: any) => c.packets.toLocaleString() },
        { key: "a_to_b", label: "A → B", num: true, render: (c: any) => size(c.a_to_b) },
        { key: "b_to_a", label: "B → A", num: true, render: (c: any) => size(c.b_to_a) },
        { key: "duration", label: "Duration", num: true, render: (c: any) => `${c.duration.toFixed(1)} s` },
      ]} />}
      {tab === "Programs" && <DataGrid id="cap-progs" rows={r.processes} search maxHeight={560} empty="Nothing of this kind was captured." cols={[
        { key: "process", label: "Program", render: (p: any) => <b style={{ fontWeight: 600 }}>{p.process}</b> },
        { key: "pid", label: "PID", mono: true },
        { key: "conversations", label: "Conversations", num: true },
        { key: "packets", label: "Packets", num: true, render: (p: any) => p.packets.toLocaleString() },
        { key: "bytes", label: "Bytes", num: true, render: (p: any) => size(p.bytes) },
        { key: "remotes", label: "Talks to", value: (p: any) => p.remotes.join(", "), render: (p: any) => <span style={{ fontSize: 12 }}><span className="mono">{p.remotes.slice(0, 6).join(", ")}{p.remote_count > 6 ? ` +${p.remote_count - 6}` : ""}</span>
          {p.names.length > 0 && <div className="muted">{p.names.slice(0, 6).join(", ")}</div>}</span> },
      ]} />}
      {tab === "Protocols" && <DataGrid id="cap-protos" rows={r.protocols} search maxHeight={560} empty="Nothing of this kind was captured." cols={[
        { key: "name", label: "Protocol", render: (p: any) => <span style={{ paddingLeft: (p.name.split(" / ").length - 1) * 18 }}>{p.name.split(" / ").pop()}</span> },
        { key: "packets", label: "Packets", num: true, render: (p: any) => p.packets.toLocaleString() },
        { key: "bytes", label: "Bytes", num: true, render: (p: any) => size(p.bytes) },
        { key: "share", label: "Share of bytes", width: "35%", value: (p: any) => p.bytes, render: (p: any) => <div className="hbar" style={{ width: `${(p.bytes / protoMax) * 100}%`, opacity: 1 - (p.name.split(" / ").length - 1) * 0.25 }} /> },
      ]} />}
      {tab === "Endpoints" && <DataGrid id="cap-endpoints" rows={r.endpoints} search maxHeight={560} empty="Nothing of this kind was captured." cols={[
        { key: "ip", label: "Address", addr: "ip" },
        { key: "local", label: "Where", value: (e: any) => (e.local ? "This PC" : ""), render: (e: any) => (e.local ? <Chip sm tone="accent">This PC</Chip> : null) },
        { key: "packets", label: "Packets", num: true, render: (e: any) => e.packets.toLocaleString() },
        { key: "sent", label: "Sent", num: true, render: (e: any) => size(e.sent) },
        { key: "received", label: "Received", num: true, render: (e: any) => size(e.received) },
      ]} />}
      {tab === "DNS" && <DataGrid id="cap-dns" rows={r.dns} search maxHeight={560} empty="Nothing of this kind was captured." cols={[
        { key: "name", label: "Name", addr: "host" },
        { key: "type", label: "Type", render: (d: any) => <>{d.type}{d.app !== "DNS" ? <small className="muted"> · {d.app}</small> : null}</> },
        { key: "answers", label: "Answers", mono: true, value: (d: any) => (d.rcode === 3 ? "Does not exist" : d.answers.join(", ")), render: (d: any) => d.rcode === 3 ? <Chip sm tone="warn">Does not exist</Chip> : <span style={{ fontSize: 12 }}>{d.answers.join(", ") || "—"}</span> },
        { key: "server", label: "Server", addr: "ip" }, { key: "client", label: "Asked by", addr: "ip" },
      ]} />}
      {tab === "DHCP" && <DataGrid id="cap-dhcp" rows={r.dhcp} search maxHeight={560} empty="Nothing of this kind was captured." cols={[
        { key: "type", label: "Message" }, { key: "client_mac", label: "Client MAC", addr: "mac" },
        { key: "yiaddr", label: "Address", addr: "ip", value: (d: any) => (d.yiaddr !== "0.0.0.0" ? d.yiaddr : "") },
        { key: "server_id", label: "DHCP server", addr: "ip", value: (d: any) => d.server_id || d.src },
        { key: "router", label: "Router", addr: "ip" }, { key: "hostname", label: "Host name" },
      ]} />}
      {tab === "Clear-text logins" && <>
        <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Passwords are masked: you see the first character and the length. Move these services to an encrypted version (HTTPS, SFTP, IMAPS, SNMPv3, SSH).</p>
        <DataGrid id="cap-creds" rows={creds} search maxHeight={560} empty="No logins or secrets were sent in clear text." cols={[
          { key: "protocol", label: "Protocol", render: (c: any) => <b style={{ fontWeight: 600 }}>{c.protocol}</b> },
          { key: "what", label: "What was sent" },
          { key: "user", label: "User name", mono: true, value: (c: any) => c.user || "" },
          { key: "secret", label: "Secret", mono: true, render: (c: any) => c.secret ? <span className="nowrap">{c.secret}{c.default && <> <Chip sm tone="bad">default</Chip></>}</span> : <span className="muted">—</span> },
          { key: "client", label: "From", addr: "ip" },
          { key: "server", label: "To", addr: "ip", value: (c: any) => `${c.server}:${c.port}`, render: (c: any) => <span className="addrcell nowrap mono">{ep(c.server, c.port)}<AddrMenu value={c.server} /></span> },
        ]} />
      </>}
    </div>
  );
}
