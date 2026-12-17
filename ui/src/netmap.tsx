import { MouseEvent as RMouseEvent, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Device } from "./api";
import { Icon } from "./icons";
import { ctxMenu, MenuSpec, openMenu } from "./menu";
import { deviceIcon, deviceName, realName } from "./ui";

/* ---------------------------------------------------------------------------------------------
 * Network map for the Overview page.
 * Two layouts over the same nodes: Radial (the gateway in the middle, devices on rings grouped by
 * type) and Tiered (Internet → gateway → one column per device type).
 * Native Windows app: node right-click menu, canvas right-click menu, double-click to connect,
 * and the layout and filter choices are all plain data, ready to move to native menus.
 * ------------------------------------------------------------------------------------------- */

export type Category = "infra" | "server" | "computer" | "phone" | "iot" | "printer" | "other";
export const CATEGORIES: { id: Category; label: string; icon: string; color: string }[] = [
  { id: "infra", label: "Network gear", icon: "router", color: "var(--s1)" },
  { id: "server", label: "Servers & storage", icon: "nas", color: "var(--s6)" },
  { id: "computer", label: "Computers", icon: "monitor", color: "var(--s5)" },
  { id: "phone", label: "Phones & tablets", icon: "devices", color: "var(--s7)" },
  { id: "iot", label: "Smart home & IoT", icon: "chip", color: "var(--s2)" },
  { id: "printer", label: "Printers", icon: "printer", color: "var(--s3)" },
  { id: "other", label: "Unidentified", icon: "unknown", color: "var(--text3)" },
];
export const catOf = (id: Category) => CATEGORIES.find((c) => c.id === id)!;

const has = (s: string, words: string[]) => words.some((w) => s.includes(w));

/** A best guess at what kind of device this is, from its type, maker and name. */
/** The device's type for the map. A specific guess from its open ports (printer port, iPhone sync, cast, Remote
 * Desktop…) wins; otherwise the maker and name decide, and a weaker port guess fills in what they can't place. */
export function categorize(d: Device): Category {
  const g = d.extra?.guess as { type?: Category; strong?: boolean } | null | undefined;
  const known = g?.type && CATEGORIES.some((c) => c.id === g.type) ? g.type : null;
  if (known && g!.strong) return known;
  const base = baseCategory(d);
  return base === "other" && known ? known : base;
}

function baseCategory(d: Device): Category {
  const k = (d.kind || "").toLowerCase();
  const v = (d.vendor || "").toLowerCase();
  const h = `${d.hostname || ""} ${d.name || ""}`.toLowerCase();
  const ann = JSON.stringify(d.extra?.announced || []).toLowerCase();
  if (has(k, ["router", "gateway", "switch", "access point", "firewall"]) || has(h, ["router", "gateway", "switch", "u6-", "uap", "unifi"])
    || has(v, ["ubiquiti", "netgear", "tp-link", "cisco", "aruba", "mikrotik", "juniper", "fortinet", "eero", "linksys", "zyxel", "draytek"])) return "infra";
  if (has(k, ["printer"]) || ann.includes("printer") || has(h, ["print", "laserjet", "officejet", "deskjet"]) || has(v, ["brother", "canon", "epson", "lexmark", "xerox", "kyocera"])) return "printer";
  if (has(k, ["nas", "server"]) || has(v, ["synology", "qnap", "vmware", "proxmox", "supermicro", "raspberry"]) || has(h, ["nas", "server", "pihole", "pi-hole", "proxmox", "esxi", "truenas", "ds9", "ds2"])) return "server";
  if (has(k, ["phone", "tablet"]) || has(h, ["iphone", "ipad", "android", "galaxy", "pixel", "phone"])) return "phone";
  if (has(k, ["speaker", "tv", "camera", "plug", "bulb", "thermostat", "display"]) || has(h, ["echo", "hue", "nest", "chromecast", "sonos", "roku", "tv", "cam", "plug", "bulb", "display"])
    || has(v, ["google", "amazon", "sonos", "roku", "signify", "philips", "nest", "ring", "wyze", "tuya", "espressif", "shelly", "lifx", "ecobee", "tado", "arlo"])) return "iot";
  if (has(h, ["desktop", "laptop", "-pc", "pc-", "macbook", "imac", "workstation"]) || has(v, ["intel", "dell", "lenovo", "microsoft", "asus", "acer", "gigabyte", "micro-star", "msi", "realtek", "apple", "hewlett", "hp"])) return "computer";
  return "other";
}

/** The icon for a node: the specific one when known, otherwise the icon of its type. */
export function nodeIcon(d: Device, c: Category): string {
  const i = deviceIcon(d);
  return i !== "devices" ? i : catOf(c).icon;
}

export type MapFilter = "all" | "mine" | "new" | "unlabelled";
export type MapLayout = "islands" | "radial" | "tiered";
export interface MapPrefs { layout: MapLayout; filter: MapFilter; addresses: boolean }
export function useMapPrefs(): [MapPrefs, (p: Partial<MapPrefs>) => void] {
  const [p, setP] = useState<MapPrefs>(() => {
    try { return { layout: "islands", filter: "all", addresses: true, ...JSON.parse(localStorage.getItem("nt-map2") || "{}") }; }
    catch { return { layout: "islands", filter: "all", addresses: true }; }
  });
  useEffect(() => { localStorage.setItem("nt-map2", JSON.stringify(p)); }, [p]);
  return [p, (x) => setP((c) => ({ ...c, ...x }))];
}

interface Node {
  key: string; x: number; y: number; icon: string; name: string; sub: string; mono: boolean;
  tone: "pc" | "gw" | "net" | "ok" | "warn" | "neutral" | "more"; size: number; device?: Device; cat?: Category; dim?: boolean;
  inline?: boolean; title?: string;
}
interface Link { from: string; to: string; d: string; kind: "net" | "lan" | "bus" }
interface Group { cat: Category; x: number; y: number; w: number; count: number }

const MAX_NODES = 40;

export function NetworkMap({ devices, pcIp, target, prefs, selected, onSelect, onOpen, deviceMenu, canvasMenu, onMore, onFocus }: {
  devices: Device[]; pcIp: string; target?: string; prefs: MapPrefs;
  selected: number | null; onSelect: (id: number | null) => void; onOpen: (d: Device) => void;
  deviceMenu: (d: Device) => MenuSpec; canvasMenu: () => MenuSpec; onMore: () => void; onFocus?: (c: Category) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(900);
  const [hover, setHover] = useState<string | null>(null);
  useLayoutEffect(() => {
    if (!box.current) return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(420, Math.round(e.contentRect.width))));
    ro.observe(box.current);
    return () => ro.disconnect();
  }, []);

  // the gateway: a router-type device, else the network's .1 address
  const gateway = useMemo(() => findGateway(devices, target), [devices, target]);

  const pass = (d: Device) => prefs.filter === "all" || (prefs.filter === "mine" && d.owned) || (prefs.filter === "new" && !!d.is_new) || (prefs.filter === "unlabelled" && !d.owned);

  const { nodes, links, groups, h, rings, hidden } = useMemo(() => {
    const order = CATEGORIES.map((c) => c.id);
    const others = devices.filter((d) => d !== gateway && d.ip !== pcIp)
      .map((d) => ({ d, c: categorize(d) }))
      .sort((a, b) => order.indexOf(a.c) - order.indexOf(b.c) || ipNum(a.d.ip) - ipNum(b.d.ip));
    // radial: how many fit on the rings without labels touching (about 124 px of ring per node)
    const rH = others.length + (gateway ? 1 : 0) > 16 ? 640 : 500;
    const outerR = { rx: Math.min(w / 2 - 96, 460), ry: rH / 2 - 64 };
    const innerR = { rx: outerR.rx * 0.55, ry: outerR.ry * 0.55 };
    const perim = (r: { rx: number; ry: number }) => Math.PI * (3 * (r.rx + r.ry) - Math.sqrt((3 * r.rx + r.ry) * (r.rx + 3 * r.ry)));
    const outerCap = Math.floor((perim(outerR) * 0.9) / 124), innerCap = Math.floor((perim(innerR) * 0.8) / 124);
    const cap = prefs.layout === "tiered" ? others.length : Math.min(MAX_NODES, outerCap + innerCap) - (gateway ? 1 : 0);
    // when not all fit, keep the ones that matter most (known, new, named), then lay them out by type
    const score = (x: { d: Device }) => (x.d.owned ? 4 : 0) + (x.d.is_new ? 2 : 0) + (realName(x.d) ? 1 : 0);
    const shown = others.length <= cap ? others
      : [...others].sort((a, b) => score(b) - score(a)).slice(0, Math.max(1, cap))
        .sort((a, b) => order.indexOf(a.c) - order.indexOf(b.c) || ipNum(a.d.ip) - ipNum(b.d.ip));
    const hidden = others.length - shown.length;
    const mk = (d: Device, c: Category, x: number, y: number, inline = false): Node => {
      const named = realName(d);
      return { key: `d${d.id}`, x, y, icon: nodeIcon(d, c), name: named || d.ip || deviceName(d), mono: !named,
        sub: named ? d.ip || "" : d.vendor || "", tone: d.owned ? "ok" : d.is_new ? "warn" : "neutral", size: 40, device: d, cat: c,
        dim: !pass(d), inline, title: `${deviceName(d)}${d.vendor ? ` · ${d.vendor}` : ""}` };
    };
    const pcNode = (x: number, y: number, inline = false): Node => ({ key: "pc", x, y, icon: "cpu", name: "This PC", sub: pcIp, mono: false, tone: "pc", size: 44, inline });
    const gwNode = (x: number, y: number): Node => gateway
      ? { ...mk(gateway, "infra", x, y), key: "gw", tone: "gw", size: 52, sub: gateway.ip || "", name: realName(gateway) || "Gateway", mono: false }
      : pcNode(x, y);
    const nodes: Node[] = [];
    const links: Link[] = [];
    const groups: Group[] = [];
    const rings: { rx: number; ry: number }[] = [];

    if (prefs.layout === "tiered") {
      // left to right: Internet → gateway → one row per device type (This PC first)
      const rows: { cat: Category | "pc"; items: { d: Device; c: Category }[] }[] = [
        ...(gateway ? [{ cat: "pc" as const, items: [] }] : []),
        ...order.filter((c) => shown.some((x) => x.c === c)).map((c) => ({ cat: c, items: shown.filter((x) => x.c === c) })),
      ];
      const rowH = 88, top = 54;
      const h = Math.max(380, top + rows.length * rowH - 10);
      const midY = top + ((rows.length - 1) * rowH) / 2;
      const netX = 54, gwX = 170, busX = 250, labelX = 270, firstX = 466, step = 120;
      const perRow = Math.max(1, Math.floor((w - firstX + step / 2 - 20) / step));
      nodes.push({ key: "net", x: netX, y: midY + 17, icon: "globe", name: "Internet", sub: "", mono: false, tone: "net", size: 40 });
      const hub = gwNode(gwX, midY + 17);
      nodes.push(hub);
      links.push({ from: "net", to: hub.key, d: `M${netX + 22},${midY} L${gwX - hub.size / 2},${midY}`, kind: "net" });
      links.push({ from: hub.key, to: "bus", d: `M${gwX + hub.size / 2},${midY} L${busX},${midY}`, kind: "bus" });
      if (rows.length > 1) links.push({ from: "bus", to: "bus", d: `M${busX},${top} L${busX},${top + (rows.length - 1) * rowH}`, kind: "bus" });
      rows.forEach((row, r) => {
        const y = top + r * rowH;
        links.push({ from: "bus", to: row.cat === "pc" ? "pc" : `g${row.cat}`, d: `M${busX},${y} L${labelX - 6},${y}`, kind: row.cat === "pc" ? "lan" : "bus" });
        if (row.cat === "pc") {
          groups.push({ cat: "other", x: labelX, y: y - 9, w: 170, count: -1 });
          const pc = pcNode(firstX, y + 19);
          nodes.push(pc);
          links.push({ from: "bus", to: "pc", d: `M${labelX + 176},${y} L${firstX - 26},${y}`, kind: "lan" });
          return;
        }
        groups.push({ cat: row.cat, x: labelX, y: y - 9, w: 170, count: row.items.length });
        const fit = row.items.length > perRow ? perRow - 1 : row.items.length;
        const lastX = firstX + Math.max(0, fit - 1) * step;
        if (fit > 0) links.push({ from: `g${row.cat}`, to: `g${row.cat}`, d: `M${labelX + 176},${y} L${lastX},${y}`, kind: "bus" });
        row.items.slice(0, fit).forEach((x, i) => {
          const node = mk(x.d, x.c, firstX + i * step, y + 18);
          nodes.push(node);
        });
        if (row.items.length > fit) {
          nodes.push({ key: `more${row.cat}`, x: firstX + fit * step, y: y + 17, icon: "more", name: `+${row.items.length - fit} more`, sub: catOf(row.cat).label, mono: false, tone: "more", size: 36, cat: row.cat });
        }
      });
      return { nodes, links, groups, h, rings, hidden };
    }

    // radial: gateway (or This PC) in the middle, the rest on one or two rings, a gap at the top for the Internet link
    const ring = gateway ? [{ pc: true } as const, ...shown] : shown;
    const n = ring.length;
    const h = rH;
    const cx = w / 2, cy = h / 2 + 14;
    nodes.push({ key: "net", x: cx, y: 40, icon: "globe", name: "Internet", sub: "", mono: false, tone: "net", size: 40 });
    const hub = gwNode(cx, cy);
    nodes.push(hub);
    links.push({ from: "net", to: hub.key, d: `M${cx},62 L${cx},${cy - hub.size / 2}`, kind: "net" });
    const outer = outerR, inner = innerR;
    const split = n > outerCap ? Math.min(innerCap, n - outerCap) : 0;
    const place = (items: typeof ring, r: { rx: number; ry: number }, gapDeg: number) => {
      if (!items.length) return;
      rings.push(r);
      const gap = (gapDeg * Math.PI) / 180;
      const start = -Math.PI / 2 + gap, span = Math.PI * 2 - gap * 2;
      items.forEach((it, i) => {
        const a = items.length === 1 ? Math.PI / 2 : start + (span * i) / (items.length - 1);
        const x = cx + r.rx * Math.cos(a), y = cy + r.ry * Math.sin(a);
        const node = "pc" in it ? pcNode(x, y) : mk(it.d, it.c, x, y);
        nodes.push(node);
        links.push({ from: hub.key, to: node.key, d: curve(cx, cy, x, y), kind: "lan" });
      });
    };
    place(ring.slice(0, split), inner, 34);
    place(ring.slice(split), outer, n - split > 10 ? 16 : 26);
    return { nodes, links, groups, h, rings, hidden };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [devices, gateway, pcIp, w, prefs.layout, prefs.filter]);

  const active = hover || (selected != null ? `d${selected}` : null) || (gateway && selected === gateway.id ? "gw" : null);
  const activeCat = nodes.find((n) => n.key === active)?.cat;
  const lit = (l: Link) => !!active && (l.to === active || (l.from === active && l.to !== "bus") || (active === "gw" && l.from === "gw")
    || (prefs.layout === "tiered" && !!activeCat && l.to === `g${activeCat}`));
  const sel = (n: Node) => !!n.device && n.device.id === selected;

  const onCanvasMenu = (e: RMouseEvent) => {
    if ((e.target as HTMLElement).closest(".nm-node")) return;
    e.preventDefault();
    openMenu(canvasMenu(), e);
  };

  return (
    <div ref={box} className={`nm nm-${prefs.layout}`} style={{ height: h }} onContextMenu={onCanvasMenu}
      onClick={(e) => { if (e.target === e.currentTarget || (e.target as HTMLElement).tagName === "svg") onSelect(null); }}>
      <svg className="nm-links" width={w} height={h} aria-hidden="true">
        {rings.map((r, i) => <ellipse key={i} cx={w / 2} cy={h / 2 + 14} rx={r.rx} ry={r.ry} className="nm-ring" />)}
        {links.map((l, i) => (
          <path key={i} d={l.d} className={`nm-link ${l.kind} ${lit(l) ? "lit" : ""} ${nodes.find((n) => n.key === l.to)?.dim ? "dim" : ""}`} />
        ))}
        {links.filter((l) => l.kind === "net").map((l, i) => <path key={`f${i}`} d={l.d} className="nm-flow" />)}
      </svg>
      {groups.map((g) => (
        g.count < 0 || !onFocus
          ? <div key={g.cat + g.x} className="nm-group" style={{ left: g.x, top: g.y, width: g.w }}>
              {g.count < 0 ? <><span className="nm-swatch" style={{ background: "var(--accent)" }} />This PC</>
                : <><span className="nm-swatch" style={{ background: catOf(g.cat).color }} />{catOf(g.cat).label}<b>{g.count}</b></>}
            </div>
          : <button key={g.cat + g.x} type="button" className="nm-group link" style={{ left: g.x, top: g.y, width: g.w }} title={`Open the ${catOf(g.cat).label} map`}
              onClick={() => onFocus(g.cat)}>
              <span className="nm-swatch" style={{ background: catOf(g.cat).color }} />{catOf(g.cat).label}<b>{g.count}</b><Icon name="chev" size={12} />
            </button>
      ))}
      {nodes.map((n) => (
        <button key={n.key} type="button" title={n.title}
          className={`nm-node t-${n.tone} ${n.inline ? "inline" : ""} ${sel(n) ? "sel" : ""} ${n.dim ? "dim" : ""} ${active === n.key ? "hot" : ""}`}
          style={{ left: n.x, top: n.y }}
          onMouseEnter={() => setHover(n.key)} onMouseLeave={() => setHover(null)}
          onFocus={() => setHover(n.key)} onBlur={() => setHover(null)}
          onClick={() => n.device ? onSelect(n.device.id === selected ? null : n.device.id) : n.tone === "more" ? (onFocus && n.cat ? onFocus(n.cat) : onMore()) : undefined}
          onDoubleClick={() => n.device && onOpen(n.device)}
          {...(n.device ? ctxMenu(() => deviceMenu(n.device!)) : {})}>
          <span className="nm-dot" style={{ width: n.size, height: n.size }}>
            <Icon name={n.icon} size={n.size >= 50 ? 22 : 18} />
            {n.cat && n.tone !== "gw" && <i className="nm-cat" style={{ background: catOf(n.cat).color }} />}
          </span>
          <span className="nm-text">
            <span className={`nm-name ${n.mono ? "mono" : ""}`}>{n.name}</span>
            {prefs.addresses && n.sub && <span className={`nm-sub ${n.mono ? "" : "mono"}`}>{n.sub}</span>}
          </span>
        </button>
      ))}
      {hidden > 0 && (
        <button type="button" className="nm-more" onClick={onMore}><Icon name="devices" size={16} />+{hidden} more on the Devices page</button>
      )}
    </div>
  );
}

export const ipNum = (ip: string | null) => (ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip.split(".").reduce((s, x) => s * 256 + +x, 0) : 4e9);

/** A gentle curve from the hub to a node, bowing the same way round the ring. */
export function curve(x1: number, y1: number, x2: number, y2: number) {
  const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
  const dx = x2 - x1, dy = y2 - y1;
  const k = 0.12;
  return `M${x1},${y1} Q${mx - dy * k},${my + dx * k} ${x2},${y2}`;
}

/** Map key, for the strip under the map. */
export function MapLegend() {
  return (
    <div className="nm-legend">
      <span><i className="lg pc" />This PC</span>
      <span><i className="lg gw" />Gateway</span>
      <span><i className="lg ok" />Known</span>
      <span><i className="lg warn" />New</span>
      <span><i className="lg neutral" />Other</span>
    </div>
  );
}

/** Islands, Radial or Tiered. */
export function LayoutToggle({ value, onChange }: { value: MapLayout; onChange: (v: MapLayout) => void }) {
  const L: [MapLayout, string, string][] = [["islands", "overview", "Islands: one group per device type"], ["radial", "broadcast", "Radial: rings around the gateway"], ["tiered", "columns", "Tiered: a row per device type"]];
  return (
    <div className="seg" role="tablist" aria-label="Map layout">
      {L.map(([l, icon, t]) => (
        <button key={l} role="tab" aria-selected={value === l} className={value === l ? "on" : ""} onClick={() => onChange(l)} title={t} aria-label={t}>
          <Icon name={icon} size={16} />
        </button>
      ))}
    </div>
  );
}

/** The gateway: a router-type device, else the network's .1 address. */
export function findGateway(devices: Device[], target?: string): Device | null {
  const base = target?.split("/")[0]?.split(".");
  const dotOne = base && base.length === 4 ? `${base[0]}.${base[1]}.${base[2]}.${+base[3] + 1}` : null;
  return devices.find((d) => /router|gateway/i.test(d.kind || "")) || devices.find((d) => d.ip && d.ip === dotOne) || null;
}
