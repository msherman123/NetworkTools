import { useApp } from "./App";
import { AddrMenu } from "./grid";
import { Icon } from "./icons";
import { ctxMenu, MenuSpec, openMenu } from "./menu";
import { plural, Stats, Verdict } from "./results";
import { Btn, Chip, Collapsible, Tone } from "./ui";

/** What a port is for, in plain words, and whether it deserves a second look. */
interface Svc { name: string; what: string; risk?: { tone: Tone; text: string; why: string }; open?: "http" | "https"; connect?: "ssh" | "rdp" | "telnet" | "smb" }
const CLEAR = { tone: "warn" as Tone, text: "Cleartext", why: "Passwords and data cross the network unencrypted." };
const DB = { tone: "bad" as Tone, text: "Database open", why: "Databases should only answer the programs that use them, not the whole network." };
const REMOTE = { tone: "warn" as Tone, text: "Remote access", why: "Anyone who can reach this port can try to sign in. Keep it off the internet." };
const BY_PORT: Record<number, Svc> = {
  21: { name: "FTP", what: "File transfer", risk: CLEAR },
  22: { name: "SSH", what: "Secure remote shell", connect: "ssh" },
  23: { name: "Telnet", what: "Remote shell", risk: { tone: "bad", text: "Cleartext login", why: "Telnet sends the password unencrypted. Use SSH." }, connect: "telnet" },
  25: { name: "SMTP", what: "Mail server" },
  53: { name: "DNS", what: "Name server" },
  67: { name: "DHCP", what: "Hands out addresses" },
  69: { name: "TFTP", what: "File transfer, no password", risk: { tone: "warn", text: "No login", why: "TFTP has no authentication: anyone can fetch (or upload) files." } },
  80: { name: "HTTP", what: "Web page", open: "http" },
  110: { name: "POP3", what: "Mail", risk: CLEAR },
  111: { name: "RPC", what: "Unix RPC port map" },
  123: { name: "NTP", what: "Time server" },
  135: { name: "MS RPC", what: "Windows remote procedure calls" },
  137: { name: "NetBIOS", what: "Windows names" },
  139: { name: "NetBIOS", what: "Windows file sharing (old)", risk: { tone: "warn", text: "File sharing", why: "File sharing should never be reachable from the internet." } },
  143: { name: "IMAP", what: "Mail", risk: CLEAR },
  161: { name: "SNMP", what: "Device management", risk: { tone: "warn", text: "Leaks details", why: "SNMP with the default 'public' community tells anyone about the device." } },
  389: { name: "LDAP", what: "Directory" },
  443: { name: "HTTPS", what: "Secure web page", open: "https" },
  445: { name: "SMB", what: "Windows file sharing", risk: { tone: "warn", text: "File sharing", why: "File sharing should never be reachable from the internet." }, connect: "smb" },
  465: { name: "SMTPS", what: "Mail (secure)" },
  500: { name: "IKE", what: "VPN" },
  515: { name: "LPD", what: "Printing" },
  548: { name: "AFP", what: "Apple file sharing" },
  554: { name: "RTSP", what: "Camera or media stream" },
  587: { name: "Submission", what: "Mail sending" },
  631: { name: "IPP", what: "Printing", open: "http" },
  636: { name: "LDAPS", what: "Directory (secure)" },
  993: { name: "IMAPS", what: "Mail (secure)" },
  995: { name: "POP3S", what: "Mail (secure)" },
  1433: { name: "SQL Server", what: "Database", risk: DB },
  1883: { name: "MQTT", what: "IoT messaging", risk: CLEAR },
  1900: { name: "UPnP", what: "Device discovery" },
  2049: { name: "NFS", what: "Unix file sharing" },
  2375: { name: "Docker", what: "Docker API", risk: { tone: "bad", text: "Unprotected", why: "The Docker API without TLS gives full control of the host to anyone who reaches it." } },
  3000: { name: "Web app", what: "Web app (often a dashboard)", open: "http" },
  3306: { name: "MySQL", what: "Database", risk: DB },
  3389: { name: "RDP", what: "Remote Desktop", risk: REMOTE, connect: "rdp" },
  5000: { name: "Web app", what: "Web app or UPnP", open: "http" },
  5001: { name: "HTTPS", what: "Secure web app", open: "https" },
  5353: { name: "mDNS", what: "Local names (Bonjour)" },
  5432: { name: "PostgreSQL", what: "Database", risk: DB },
  5900: { name: "VNC", what: "Remote screen", risk: { tone: "warn", text: "Remote access", why: "VNC often has a weak or no password." } },
  5984: { name: "CouchDB", what: "Database", risk: DB },
  5985: { name: "WinRM", what: "Windows remote management", risk: REMOTE },
  5986: { name: "WinRM", what: "Windows remote management (secure)" },
  6379: { name: "Redis", what: "Database", risk: DB },
  6443: { name: "Kubernetes", what: "Cluster API" },
  7547: { name: "TR-069", what: "ISP remote management", risk: { tone: "warn", text: "ISP access", why: "Your provider can manage the router through this port; it has had serious flaws." } },
  8000: { name: "Web app", what: "Web page", open: "http" },
  8008: { name: "HTTP", what: "Web page", open: "http" },
  8080: { name: "HTTP", what: "Web page or proxy", open: "http" },
  8081: { name: "HTTP", what: "Web page", open: "http" },
  8443: { name: "HTTPS", what: "Secure web page", open: "https" },
  8883: { name: "MQTT", what: "IoT messaging (secure)" },
  8888: { name: "HTTP", what: "Web page", open: "http" },
  9000: { name: "Web app", what: "Web page", open: "http" },
  9100: { name: "JetDirect", what: "Raw printing" },
  9200: { name: "Elasticsearch", what: "Search database", risk: DB },
  10250: { name: "Kubelet", what: "Kubernetes node" },
  11211: { name: "Memcached", what: "Cache", risk: DB },
  27017: { name: "MongoDB", what: "Database", risk: DB },
  32400: { name: "Plex", what: "Media server", open: "http" },
};

function svcOf(p: any): Svc {
  const known = BY_PORT[p.port];
  const s = String(p.service || "").toLowerCase();
  if (p.protocol === "udp") return known ? { ...known, open: undefined, connect: undefined } : { name: p.service || "Unknown", what: "UDP service" };
  if (known) return known;
  if (/https|ssl/.test(s)) return { name: p.service, what: "Secure web page", open: "https" };
  if (/http/.test(s)) return { name: p.service, what: "Web page", open: "http" };
  if (/ssh/.test(s)) return { name: "SSH", what: "Secure remote shell", connect: "ssh" };
  return { name: p.service || "Unknown", what: p.service ? "" : "No well-known service on this port" };
}

/** Connect page link for this exact service: proto/host/port (the Connect page fills in that protocol and port). */
const connectTo = (ip: string, p: any, s: Svc) => `connect/${s.connect}/${encodeURIComponent(ip)}/${p.port}`;
const url = (ip: string, p: any, kind: "http" | "https") => `${kind}://${ip.includes(":") ? `[${ip}]` : ip}${(kind === "http" && p.port === 80) || (kind === "https" && p.port === 443) ? "" : `:${p.port}`}/`;

/** Open ports grouped by host, each with what it is for, its product, a risk note and the obvious next step.
 *  Right-click candidates for the native app: a port row (Open in browser, Connect, Copy address:port) and
 *  the host header (the address menu: Host dossier, Ping, Traceroute, Connect, Monitor, Copy). */
export function PortsView({ d }: { d: any }) {
  const { go, toast } = useApp();
  const hosts: any[] = d.hosts || [];
  const withPorts = hosts.filter((h) => h.ports.length);
  const all = hosts.flatMap((h) => h.ports.map((p: any) => ({ h, p, s: svcOf(p) })));
  const risky = all.filter((x) => x.s.risk || x.p.findings);
  const findings = all.reduce((n, x) => n + (x.p.findings || 0), 0);
  const label = !d.multi && hosts[0]?.name ? `${hosts[0].name} (${d.label})` : d.label;

  const portMenu = (ip: string, p: any, s: Svc): MenuSpec => ({ label: `Port ${p.port} on ${ip}`, head: `${ip}:${p.port}/${p.protocol}`, items: [
    s.open && { icon: "external", label: "Open in browser", onClick: () => window.open(url(ip, p, s.open!), "_blank", "noopener") },
    s.connect && { icon: "connect", label: "Connect", onClick: () => go(connectTo(ip, p, s)) },
    "-",
    { icon: "copy", label: "Copy address and port", onClick: () => { navigator.clipboard.writeText(`${ip}:${p.port}`); toast(`Copied ${ip}:${p.port}`); } },
    p.product && { icon: "copy", label: "Copy product and version", onClick: () => { navigator.clipboard.writeText(p.product); toast("Copied"); } },
  ] });

  const verdict = d.running
    ? <Verdict tone="accent" icon="scan" title={`Scanning ${label}`} sub={`${plural(all.length, "open port")} found so far · ${d.scanned || "checking ports"}`} />
    : !all.length
      ? <Verdict tone="info" icon="shield" title={d.multi ? `No open ports on any of ${d.targets} addresses in ${d.label}` : `No open ports on ${label}`}
          sub={`${d.scanned || "Ports"} checked. A firewall that drops probes looks the same as a closed port.${d.nmap ? "" : " Install Nmap in Settings > Add-ons to scan more ports."}`} />
      : risky.length
        ? <Verdict tone={risky.some((x) => x.s.risk?.tone === "bad" || x.p.findings) ? "bad" : "warn"} icon="alert"
            title={`${plural(all.length, "open port")} on ${d.multi ? `${plural(withPorts.length, "host")} in ${d.label}` : label}, ${risky.length} worth a look`}
            sub={`${d.scanned || ""}${findings ? ` · ${plural(findings, "vulnerability finding")}` : ""}. Ports worth a look are marked below.`} />
        : <Verdict tone="ok" icon="check" title={`${plural(all.length, "open port")} on ${d.multi ? `${plural(withPorts.length, "host")} in ${d.label}` : label}`}
            sub={`${d.scanned || ""}. Nothing here stands out as risky.`} />;

  const card = (h: any) => (
    <div className="portlist" role="list">
      {h.ports.map((p: any) => {
        const s = svcOf(p);
        const menu = () => portMenu(h.ip, p, s);
        return (
          <div key={`${p.port}/${p.protocol}`} className="portrow" role="listitem" tabIndex={0} {...ctxMenu(menu)}
            onDoubleClick={() => { if (s.open) window.open(url(h.ip, p, s.open), "_blank", "noopener"); else if (s.connect) go(connectTo(h.ip, p, s)); }}>
            <div className="portnum">{p.port}<small>{p.protocol.toUpperCase()}</small></div>
            <div className="portsvc"><b>{s.name}</b>{s.what && <small>{s.what}</small>}</div>
            <div className="portprod">{p.pending ? <span className="muted measuring">Checking version…</span> : p.product ? <span className="mono" style={{ fontSize: "var(--fs-caption)" }}>{p.product}</span> : <span className="muted">—</span>}</div>
            <div className="portacts">
              {p.findings > 0 && <Chip sm tone="bad" icon="alert" title="Nmap's vulnerability scripts flagged this port. See Script findings below.">{plural(p.findings, "finding")}</Chip>}
              {s.risk && <Chip sm tone={s.risk.tone} title={s.risk.why}>{s.risk.text}</Chip>}
              {s.open && <Btn sm icon="external" onClick={() => window.open(url(h.ip, p, s.open!), "_blank", "noopener")} title={url(h.ip, p, s.open)}>Open</Btn>}
              {!s.open && s.connect && <Btn sm icon="connect" onClick={() => go(connectTo(h.ip, p, s))}>Connect</Btn>}
              <button type="button" className="iconbtn sm" aria-label={`Actions for port ${p.port}`} aria-haspopup="menu"
                onClick={(e) => openMenu(menu(), e.currentTarget, e.currentTarget)}><Icon name="more" size={16} /></button>
            </div>
          </div>
        );
      })}
    </div>
  );
  const head = (h: any) => (
    <span className="addrcell row" style={{ gap: "var(--sp-2)", minWidth: 0 }}>
      <span className="mono" style={{ fontWeight: 600 }}>{h.ip}</span>{h.name && <span className="muted ellipsis">{h.name}</span>}<AddrMenu value={h.ip} kind="ip" />
    </span>
  );
  const quiet = hosts.length - withPorts.length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-4)" }}>
      {verdict}
      {all.length > 0 && <Stats items={[
        { label: "open ports", value: all.length },
        ...(d.multi ? [{ label: `of ${d.targets} addresses have open ports`, value: withPorts.length }] : []),
        { label: "worth a look", value: risky.length, tone: (risky.length ? "warn" : undefined) as Tone | undefined },
        ...(findings ? [{ label: "vulnerability findings", value: findings, tone: "bad" as Tone }] : []),
        { label: "web pages", value: all.filter((x) => x.s.open).length, title: "Ports with a web page you can open" },
      ]} />}
      {!d.multi && withPorts.length === 1 && <div className="porthost">{card(withPorts[0])}</div>}
      {d.multi && withPorts.map((h, i) => (
        <Collapsible key={h.ip} title={head(h)} defaultOpen={i < 4 || withPorts.length <= 6}
          hint={<>{plural(h.ports.length, "open port")}{h.ports.some((p: any) => svcOf(p).risk || p.findings) ? " · worth a look" : ""}</>}>
          {card(h)}
        </Collapsible>
      ))}
      {d.multi && !d.running && quiet > 0 && withPorts.length > 0 && <div className="rcaption">{plural(quiet, "other address", "other addresses")} answered with no open ports, or did not answer.</div>}
      {all.length > 0 && <div className="rcaption">Double-click a port to open it. Right-click for more. Hover a marked port to see why it is worth a look.</div>}
    </div>
  );
}
