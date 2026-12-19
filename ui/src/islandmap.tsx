import { MouseEvent as RMouseEvent, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Device } from "./api";
import { Icon } from "./icons";
import { ctxMenu, MenuSpec, openMenu } from "./menu";
import { categorize, Category, CATEGORIES, catOf, findGateway, ipNum, MapPrefs, nodeIcon } from "./netmap";
import { deviceName, realName } from "./ui";

/* ---------------------------------------------------------------------------------------------
 * Island map (Overview design B): the gateway in the middle, one island per device type around it,
 * devices packed inside their island. Same interactions as the radial map: click for details,
 * double-click to connect, right-click for the device or map menu.
 * ------------------------------------------------------------------------------------------- */

interface INode { key: string; x: number; y: number; icon: string; name: string; sub: string; mono: boolean; tone: string; size: number;
  device?: Device; cat?: Category | "pc"; dim?: boolean; more?: number }
interface Island { cat: Category | "pc"; x: number; y: number; r: number; label: string; color: string; count: number }

const PER_ISLAND = 7;

/** Offsets of k devices inside an island, and the island's radius. */
function pack(k: number): { pts: [number, number][]; r: number } {
  if (k <= 1) return { pts: [[0, 10]], r: 54 };
  if (k === 2) return { pts: [[-54, -4], [54, -4]], r: 100 };
  if (k === 7) return { pts: [[0, -6], ...Array.from({ length: 6 }, (_, i) => ring(i, 6, 84))], r: 134 };
  const d = Math.max(46, 88 / (2 * Math.sin(Math.PI / k)));
  return { pts: Array.from({ length: k }, (_, i) => ring(i, k, d)), r: d + 50 };
}
function ring(i: number, k: number, d: number): [number, number] {
  const a = -Math.PI / 2 + (i * 2 * Math.PI) / k;
  return [d * Math.cos(a), d * Math.sin(a) - 6];
}

export function IslandMap({ devices, pcIp, target, prefs, selected, onSelect, onOpen, deviceMenu, canvasMenu, onMore, onFocus, height = 480 }: {
  devices: Device[]; pcIp: string; target?: string; prefs: MapPrefs; selected: number | null; onSelect: (id: number | null) => void;
  onOpen: (d: Device) => void; deviceMenu: (d: Device) => MenuSpec; canvasMenu: () => MenuSpec; onMore: () => void; onFocus?: (c: Category) => void; height?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(800);
  const [hover, setHover] = useState<string | null>(null);
  useLayoutEffect(() => {
    if (!box.current) return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(460, Math.round(e.contentRect.width))));
    ro.observe(box.current);
    return () => ro.disconnect();
  }, []);
  const gateway = useMemo(() => findGateway(devices, target), [devices, target]);
  const pass = (d: Device) => prefs.filter === "all" || (prefs.filter === "mine" && d.owned) || (prefs.filter === "new" && !!d.is_new) || (prefs.filter === "unlabelled" && !d.owned);

  const { nodes, islands, links, gw, h } = useMemo(() => {
    const order = CATEGORIES.map((c) => c.id);
    const groups: { cat: Category | "pc"; items: Device[] }[] = [];
    if (gateway) groups.push({ cat: "pc", items: [] });
    for (const c of order) {
      const items = devices.filter((d) => d !== gateway && d.ip !== pcIp && categorize(d) === c)
        .sort((a, b) => Number(b.owned) - Number(a.owned) || Number(!!b.is_new) - Number(!!a.is_new) || ipNum(a.ip) - ipNum(b.ip));
      if (items.length) groups.push({ cat: c, items });
    }
    const sizes = groups.map((g) => pack(g.cat === "pc" ? 1 : Math.min(PER_ISLAND, g.items.length)).r);
    const maxR = Math.max(60, ...sizes);
    const n0 = groups.length;
    const angle = (i: number) => -Math.PI / 2 + ((i + 0.5) * 2 * Math.PI) / n0;
    // widest orbit the width allows, then the shortest height at which no two islands touch
    const rx = Math.max(150, w / 2 - maxR - 14);
    let ry = Math.max(120, Math.min(rx * 0.62, 260));
    const fits = (ry: number) => groups.every((_, i) => {
      const j = (i + 1) % n0;
      if (n0 < 2 || i === j) return true;
      const a = angle(i), b = angle(j);
      const d = Math.hypot(rx * (Math.cos(a) - Math.cos(b)), ry * (Math.sin(a) - Math.sin(b)));
      const dc = Math.hypot(rx * Math.cos(a), ry * Math.sin(a));
      return d >= sizes[i] + sizes[j] + 10 && dc >= sizes[i] + 44;
    });
    while (!fits(ry) && ry < 440) ry += 10;
    const h = Math.max(height, Math.round(2 * (ry + maxR) + 44));
    const cx = w / 2, cy = h / 2 + 22;
    const nodes: INode[] = [], islands: Island[] = [], links: { d: string; cat: Category | "pc"; color: string }[] = [];
    const gwN: INode = gateway
      ? { key: "gw", x: cx, y: cy, icon: "router", name: realName(gateway) || "Gateway", sub: gateway.ip || "", mono: false, tone: "gw", size: 56, device: gateway }
      : { key: "pc", x: cx, y: cy, icon: "cpu", name: "This PC", sub: pcIp, mono: false, tone: "pc", size: 52 };
    nodes.push({ key: "net", x: cx, y: 34, icon: "globe", name: "Internet", sub: "", mono: false, tone: "net", size: 38 });
    nodes.push(gwN);
    groups.forEach((g, i) => {
      const a = angle(i);
      const x = cx + rx * Math.cos(a), y = cy + ry * Math.sin(a);
      const isPc = g.cat === "pc";
      const shownItems = isPc ? [] : g.items.length > PER_ISLAND ? g.items.slice(0, PER_ISLAND - 1) : g.items;
      const k = isPc ? 1 : Math.min(PER_ISLAND, g.items.length);
      const { pts, r } = pack(k);
      const color = isPc ? "var(--accent)" : catOf(g.cat as Category).color;
      islands.push({ cat: g.cat, x, y, r, label: isPc ? "This PC" : catOf(g.cat as Category).label, color, count: isPc ? 1 : g.items.length });
      const dist = Math.hypot(x - cx, y - cy) || 1;
      const ex = x - ((x - cx) / dist) * r, ey = y - ((y - cy) / dist) * r;
      const sx = cx + ((x - cx) / dist) * (gwN.size / 2 + 6), sy = cy + ((y - cy) / dist) * (gwN.size / 2 + 6);
      links.push({ d: `M${sx},${sy} L${ex},${ey}`, cat: g.cat, color });
      if (isPc) { nodes.push({ key: "pc", x, y: y + 10, icon: "cpu", name: "This PC", sub: pcIp, mono: false, tone: "pc", size: 44, cat: "pc" }); return; }
      shownItems.forEach((d, j) => {
        const named = realName(d);
        nodes.push({ key: `d${d.id}`, x: x + pts[j][0], y: y + pts[j][1], icon: nodeIcon(d, g.cat as Category), name: named || d.ip || deviceName(d), mono: !named,
          sub: named ? d.ip || "" : d.vendor || "", tone: d.owned ? "ok" : d.is_new ? "warn" : "neutral", size: 36, device: d, cat: g.cat, dim: !pass(d) });
      });
      if (g.items.length > PER_ISLAND) {
        const j = PER_ISLAND - 1;
        nodes.push({ key: `more${g.cat}`, x: x + pts[j][0], y: y + pts[j][1], icon: "more", name: `+${g.items.length - j} more`, sub: "", mono: false, tone: "more", size: 36, cat: g.cat, more: g.items.length - j });
      }
    });
    return { nodes, islands, links, gw: gwN, h };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [devices, gateway, pcIp, w, height, prefs.filter]);

  const hotCat = nodes.find((n) => n.key === hover || (n.device && n.device.id === selected && n.key !== "gw"))?.cat;
  const onCanvasMenu = (e: RMouseEvent) => {
    if ((e.target as HTMLElement).closest(".nm-node")) return;
    e.preventDefault();
    openMenu(canvasMenu(), e);
  };
  const cx = w / 2;

  return (
    <div ref={box} className="nm isl" style={{ height: h }} onContextMenu={onCanvasMenu}
      onClick={(e) => { if (e.target === e.currentTarget || (e.target as HTMLElement).tagName === "svg") onSelect(null); }}>
      <svg className="nm-links" width={w} height={h} aria-hidden="true">
        <defs>
          {islands.map((i) => (
            <radialGradient key={i.label} id={`isl-${i.cat}`}>
              <stop offset="0%" stopColor={i.color} stopOpacity="0.16" />
              <stop offset="100%" stopColor={i.color} stopOpacity="0.04" />
            </radialGradient>
          ))}
        </defs>
        <path d={`M${cx},56 L${cx},${gw.y - gw.size / 2 - 6}`} className="nm-link net" />
        <path d={`M${cx},56 L${cx},${gw.y - gw.size / 2 - 6}`} className="nm-flow" />
        {links.map((l, i) => <path key={i} d={l.d} className={`isl-link ${hotCat === l.cat ? "lit" : ""}`} style={{ stroke: l.color }} />)}
        {islands.map((i) => (
          <circle key={i.label} cx={i.x} cy={i.y} r={i.r} fill={`url(#isl-${i.cat})`} className={`isl-shape ${hotCat === i.cat ? "lit" : ""} ${onFocus && i.cat !== "pc" ? "focusable" : ""}`} style={{ stroke: i.color }}
            onClick={onFocus && i.cat !== "pc" ? (e) => { e.stopPropagation(); onFocus(i.cat as Category); } : undefined} />
        ))}
      </svg>
      {islands.map((i) => (
        onFocus && i.cat !== "pc"
          ? <button key={i.label} type="button" className="isl-label link" style={{ left: i.x, top: i.y - i.r }} title={`Open the ${i.label} map`} onClick={() => onFocus(i.cat as Category)}>
              <span className="nm-swatch" style={{ background: i.color, borderRadius: "50%" }} />{i.label}<b>{i.count}</b><Icon name="chev" size={12} />
            </button>
          : <div key={i.label} className="isl-label" style={{ left: i.x, top: i.y - i.r }}>
              <span className="nm-swatch" style={{ background: i.color, borderRadius: "50%" }} />{i.label}{i.cat !== "pc" && <b>{i.count}</b>}
            </div>
      ))}
      {nodes.map((n) => (
        <button key={n.key} type="button" title={n.device ? `${deviceName(n.device)}${n.device.vendor ? ` · ${n.device.vendor}` : ""}` : undefined}
          className={`nm-node t-${n.tone} ${n.device && n.device.id === selected ? "sel" : ""} ${n.dim ? "dim" : ""} ${hover === n.key ? "hot" : ""}`}
          style={{ left: n.x, top: n.y }}
          onMouseEnter={() => setHover(n.key)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(n.key)} onBlur={() => setHover(null)}
          onClick={() => n.device ? onSelect(n.device.id === selected ? null : n.device.id) : n.more ? (onFocus && n.cat && n.cat !== "pc" ? onFocus(n.cat) : onMore()) : undefined}
          onDoubleClick={() => n.device && onOpen(n.device)}
          {...(n.device ? ctxMenu(() => deviceMenu(n.device!)) : {})}>
          <span className="nm-dot" style={{ width: n.size, height: n.size }}><Icon name={n.icon} size={n.size >= 50 ? 22 : 16} /></span>
          <span className="nm-text">
            <span className={`nm-name ${n.mono ? "mono" : ""}`}>{n.name}</span>
            {prefs.addresses && n.sub && <span className={`nm-sub ${n.mono ? "" : "mono"}`}>{n.sub}</span>}
          </span>
        </button>
      ))}
    </div>
  );
}
