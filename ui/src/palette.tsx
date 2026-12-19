import { useEffect, useMemo, useRef, useState } from "react";
import { ago, api, Device, Job } from "./api";
import { FOOT_NAV, MAIN_NAV, useApp } from "./App";
import { Icon } from "./icons";
import { THEMES } from "./theme";
import { recentTools } from "./shell";
import { deviceIcon, deviceName } from "./ui";

interface Item { key: string; group: string; icon: string; title: string; sub?: string; hint?: string; run: () => void }

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const RANGE = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2}|-\d{1,3}|-(\d{1,3}\.){3}\d{1,3})$/;
const HOST = /^(?=.*[a-z])[a-z0-9-]+(\.[a-z0-9-]+)+\.?$/i;
const looksLikeTarget = (s: string) => IPV4.test(s) || RANGE.test(s) || HOST.test(s) || /^[0-9a-f:]+:[0-9a-f:]*$/i.test(s) && s.includes("::");

/** Words you can type before a target, such as "trace 8.8.8.8" or "scan 192.168.1.0/24". */
const VERBS: Record<string, string> = {
  investigate: "investigate", inv: "investigate", look: "investigate", ping: "ping", sweep: "ping", trace: "traceroute", traceroute: "traceroute",
  tracert: "traceroute", route: "traceroute", scan: "port_scan", ports: "port_scan", nmap: "port_scan", connect: "connect", ssh: "connect",
  rdp: "connect", dns: "dns_lookup", lookup: "dns_lookup", dig: "dns_lookup", nslookup: "dns_lookup", capture: "packet_capture",
  sniff: "packet_capture", pcap: "packet_capture", snmp: "snmp_walk", discover: "lan_discovery", subnet: "subnet",
  recon: "domain_recon", domain: "domain_recon", whois: "domain_recon", spf: "domain_recon", dmarc: "domain_recon",
};

export function Palette({ initial, onClose }: { initial: string; onClose: () => void }) {
  const { go, tools, runTool, appearance, favorites, layout } = useApp();
  const [q, setQ] = useState(initial);
  const [sel, setSel] = useState(0);
  const [devices, setDevices] = useState<Device[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);

  useEffect(() => {
    input.current?.focus();
    api<Device[]>("/api/devices").then(setDevices).catch(() => {});
    api<Job[]>("/api/jobs").then(setJobs).catch(() => {});
  }, []);

  const items = useMemo<Item[]>(() => {
    const raw = q.trim();
    const needle = raw.toLowerCase();
    const words = raw.split(/\s+/);
    const verb = words.length > 1 ? VERBS[words[0].toLowerCase()] : undefined;
    const target = verb ? words.slice(1).join(" ") : looksLikeTarget(raw) ? raw : "";
    const isRange = RANGE.test(target);
    const isIp = IPV4.test(target);
    const toolName = (id: string) => tools.find((t) => t.id === id)?.name || id;
    const out: Item[] = [];
    const close = (f: () => void) => () => { onClose(); f(); };

    if (target) {
      const acts: [string, string, string, string, () => void][] = [
        ["investigate", "investigate", isRange ? `Host dossier for every host in ${target}` : `Host dossier for ${target}`, "Names, ports, web and TLS, shares and more", () => go(`investigate/${encodeURIComponent(target)}`)],
        ["ping", "pulse", isRange ? `Ping sweep ${target}` : `Ping ${target}`, isRange ? "Find the hosts that answer" : "Reachability and latency", () => runTool("ping", { host: target })],
        ["traceroute", "route", `Traceroute to ${target}`, "Map hops, owners and latency", () => runTool("traceroute", { host: target })],
        ["port_scan", "scan", `Port scan ${target}`, "Open ports and services", () => runTool("port_scan", { target })],
        ...(isRange ? [["lan_discovery", "lan", `Discover devices on ${target}`, "ARP, names and vendors", () => runTool("lan_discovery", { network: target })] as [string, string, string, string, () => void]] : []),
        ...(!isRange ? [["connect", "connect", `Connect to ${target}`, "SSH, Remote Desktop, web or file share", () => go(`connect/${encodeURIComponent(target)}`)] as [string, string, string, string, () => void]] : []),
        ...(!isIp && !isRange ? [["domain_recon", "globe", `Domain recon ${target}`, "DNS, mail security, subdomains and registration", () => runTool("domain_recon", { domain: target })] as [string, string, string, string, () => void]] : []),
        ...(!isIp && !isRange ? [["dns_lookup", "globe", `DNS lookup ${target}`, "Records from your resolver", () => runTool("dns_lookup", { name: target })] as [string, string, string, string, () => void]] : []),
        ...(!isRange ? [["packet_capture", "capture", `Packet capture filtered to ${target}`, "Opens the capture with this host filled in", () => runTool("packet_capture", { host: target }, false)] as [string, string, string, string, () => void]] : []),
        ...(!isRange ? [["snmp_walk", "router", `SNMP walk ${target}`, "Opens SNMP walk with this host filled in", () => runTool("snmp_walk", { host: target }, false)] as [string, string, string, string, () => void]] : []),
        ...(isRange ? [["subnet", "subnet", `Subnet details for ${target}`, "Size, mask and usable range", () => runTool("subnet", { cidr: target })] as [string, string, string, string, () => void]] : []),
      ];
      const available = acts.filter(([id]) => id === "investigate" || id === "connect" || tools.some((t) => t.id === id));
      available.sort((a, b) => (a[0] === verb ? -1 : b[0] === verb ? 1 : 0));
      available.forEach(([id, icon, title, sub, f]) => out.push({ key: `run-${id}`, group: "Run", icon, title, sub, run: close(f) }));
    }

    const match = (...xs: (string | null | undefined)[]) => !needle || xs.some((x) => x && x.toLowerCase().includes(verb ? words.slice(1).join(" ").toLowerCase() : needle));

    // Devices
    if (needle) {
      devices.filter((d) => match(deviceName(d), d.ip, d.mac, d.vendor, d.hostname, d.bt_address)).slice(0, 5).forEach((d) => out.push({
        key: `dev-${d.id}`, group: "Devices", icon: deviceIcon(d), title: deviceName(d),
        sub: [d.ip, d.vendor, d.mediums.join(", ")].filter(Boolean).join(" · "), hint: "Open",
        run: close(() => go(`devices/${encodeURIComponent(d.ip || d.mac || d.bt_address || deviceName(d))}`)),
      }));
    }

    // Favorites and recently used tools, when nothing is typed
    if (!needle) {
      const seen = new Set<string>();
      [...favorites.ids.map((id) => ["Favorites", id]), ...recentTools().map((id) => ["Recent tools", id])].forEach(([group, id]) => {
        const t = tools.find((x) => x.id === id);
        if (!t || seen.has(id) || (group === "Recent tools" && seen.size >= favorites.ids.length + 4)) return;
        seen.add(id);
        out.push({ key: `${group}-${id}`, group, icon: group === "Favorites" ? "star" : t.icon, title: t.name, sub: t.description, hint: "Open",
          run: close(() => go(`tools/${t.id}`)) });
      });
    }
    // Sections
    if (needle) layout.sections.filter((s) => s.name.toLowerCase().includes(needle)).forEach((s) => out.push({
      key: `sec-${s.id}`, group: "Tools", icon: s.icon, title: s.name, sub: `${s.tools.length} tools`, hint: "Section", run: close(() => go(`section/${s.id}`)) }));
    // Tools
    const tmatch = tools.filter((t) => !needle || `${t.name} ${t.category} ${t.description}`.toLowerCase().includes(needle));
    (needle ? tmatch.slice(0, 6) : []).forEach((t) => out.push({
      key: `tool-${t.id}`, group: "Tools", icon: t.icon, title: t.name, sub: t.description, hint: t.ready ? "Open" : "Setup needed",
      run: close(() => (t.id === "investigate" ? go("investigate") : go(`tools/${t.id}`))),
    }));

    // Places
    [...MAIN_NAV, ["tools", "All tools", "tools"] as [string, string, string], ...FOOT_NAV,
      ["settings/networks", "Networks (saved networks, known devices)", "subnet"] as [string, string, string],
      ["settings/appearance", "Theme and appearance", "palette"] as [string, string, string],
      ["settings/addons", "Add-ons", "install"] as [string, string, string]].filter(([, label]) => !needle || label.toLowerCase().includes(needle))
      .forEach(([id, label, icon]) => out.push({ key: `go-${id}`, group: "Go to", icon, title: label, run: close(() => go(id)) }));
    if (!needle || "network watch".includes(needle) || "watch".includes(needle)) {
      if (needle) out.push({ key: "go-watch", group: "Go to", icon: "broadcast", title: "Network watch", sub: "Monitor tab", run: close(() => go("monitor/watch")) });
    }

    // Recent runs
    jobs.filter((j) => match(toolName(j.tool), j.summary, JSON.stringify(j.params || {}))).slice(0, needle ? 4 : 5).forEach((j) => out.push({
      key: `job-${j.id}`, group: "Recent runs", icon: "history", title: `${toolName(j.tool)}${j.params?.target || j.params?.host ? ` · ${j.params.target || j.params.host}` : ""}`,
      sub: j.summary || j.error || "Running…", hint: ago(j.started), run: close(() => go(`jobs/${j.id}`)),
    }));

    // Appearance
    if (needle && ("theme".includes(needle) || needle.startsWith("theme") || THEMES.some((t) => t.name.toLowerCase().includes(needle)) || "dark".includes(needle) || "light".includes(needle))) {
      THEMES.filter((t) => needle.startsWith("theme") || "theme".includes(needle) || t.name.toLowerCase().includes(needle) || (t.dark ? "dark" : "light").includes(needle))
        .forEach((t) => out.push({ key: `theme-${t.id}`, group: "Appearance", icon: t.dark ? "moon" : "sun", title: `Theme: ${t.name}`, sub: t.sub,
          hint: appearance.active === t.id ? "Current" : "", run: close(() => appearance.update({ theme: t.id, followSystem: false })) }));
    }
    return out;
  }, [q, devices, jobs, tools, go, runTool, onClose, appearance, favorites, layout]);

  useEffect(() => { setSel(0); }, [q]);
  useEffect(() => { list.current?.querySelector(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" }); }, [sel]);

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") { e.preventDefault(); onClose(); }
    else if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(items.length - 1, s + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
    else if (e.key === "Enter") { e.preventDefault(); items[sel]?.run(); }
  };

  let lastGroup = "";
  return (
    <div className="scrim" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Command palette" onKeyDown={onKey}>
        <div className="palette-in">
          <Icon name="search" size={16} />
          <input ref={input} type="text" role="combobox" aria-expanded="true" aria-controls="palette-list" aria-activedescendant={items[sel] ? `pi-${sel}` : undefined}
            aria-label="Search devices, tools and pages, or type an address" placeholder="Search, or type an address like 8.8.8.8 or 'trace 1.1.1.1'"
            value={q} onChange={(e) => setQ(e.target.value)} />
          <span className="kbd">Esc</span>
        </div>
        <div className="palette-list" id="palette-list" role="listbox" ref={list}>
          {items.length === 0 && <div className="empty" style={{ padding: 28 }}>Nothing matches. Type an IP, host name or range to run a tool on it.</div>}
          {items.map((it, i) => {
            const head = it.group !== lastGroup ? <div className="palette-grp" key={`g-${it.group}`}>{it.group}</div> : null;
            lastGroup = it.group;
            return (
              <div key={it.key} style={{ display: "contents" }}>
                {head}
                <div id={`pi-${i}`} data-i={i} role="option" aria-selected={i === sel} className={`palette-item ${i === sel ? "on" : ""}`}
                  onMouseMove={() => setSel(i)} onClick={() => it.run()}>
                  <span className={`tile ${i === sel ? "accent" : ""}`} style={{ width: 30, height: 30 }}><Icon name={it.icon} size={16} /></span>
                  <span style={{ minWidth: 0, flex: 1 }}>
                    <span className="ellipsis" style={{ display: "block", fontWeight: 600 }}>{it.title}</span>
                    {it.sub && <span className="ellipsis muted" style={{ display: "block", fontSize: "var(--fs-caption)" }}>{it.sub}</span>}
                  </span>
                  {(it.hint || i === sel) && <span className="muted" style={{ fontSize: "var(--fs-caption)", whiteSpace: "nowrap" }}>{i === sel ? "Enter" : it.hint}</span>}
                </div>
              </div>
            );
          })}
        </div>
        <div className="palette-foot"><span>Up and down to move</span><span>Enter to run</span><span>Type an address to see what you can run on it</span></div>
      </div>
    </div>
  );
}
