import { Component, ErrorInfo, ReactNode, RefObject, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./icons";

export type Tone = "neutral" | "accent" | "ok" | "warn" | "bad";

export function Tile({ icon, size = 32, tone = "neutral" }: { icon: string; size?: number; tone?: Tone }) {
  return (
    <span className={`tile ${tone}`} style={{ width: size, height: size, borderRadius: size >= 40 ? 12 : 8 }}>
      <Icon name={icon} size={Math.round(size * 0.5)} />
    </span>
  );
}

export function Chip({ children, tone = "neutral", icon, sm, title }: { children: ReactNode; tone?: Tone; icon?: string; sm?: boolean; title?: string }) {
  return <span className={`chip ${tone === "neutral" ? "" : tone} ${sm ? "sm" : ""}`} title={title}>{icon && <Icon name={icon} size={12} />}{children}</span>;
}

export function Btn({ children, kind = "secondary", icon, onClick, disabled, sm, title, type = "button" }: {
  children?: ReactNode; kind?: "primary" | "secondary" | "danger" | "dangerfill" | "ghost"; icon?: string; onClick?: () => void;
  disabled?: boolean; sm?: boolean; title?: string; type?: "button" | "submit" }) {
  return (
    <button type={type} className={`btn ${kind === "secondary" ? "" : kind} ${sm ? "sm" : ""}`} onClick={onClick} disabled={disabled} title={title}>
      {icon && <Icon name={icon} size={15} />}{children}
    </button>
  );
}

/** A small (i) button that shows a short explanation on hover, focus or click. */
export function InfoTip({ label, children }: { label: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <span className="infotip" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button type="button" className="iconbtn xs" aria-label={label} aria-expanded={open} onClick={() => setOpen(!open)}
        onFocus={() => setOpen(true)} onBlur={() => setOpen(false)} onKeyDown={(e) => { if (e.key === "Escape") setOpen(false); }}>
        <Icon name="info" size={15} />
      </button>
      {open && <span className="popover infotip-pop" role="tooltip">{children}</span>}
    </span>
  );
}

/** One collapsible section, the same everywhere: a header row you click (title, a short hint of what is inside,
 *  an optional badge and actions) and a body that shows only when open. variant "panel" is a bordered block for
 *  detail under a summary; "inline" is a light divider row for folds inside a card (Advanced options, Raw output);
 *  "section" is a page-level heading over a group of cards. keepMounted keeps a closed body in the page (hidden),
 *  for bodies that load data the rest of the page uses.
 *  With storeKey the open/closed choice is remembered between visits. */
export function Collapsible({ title, hint, badge, icon, actions, children, defaultOpen = false, open: openProp, onToggle, storeKey, variant = "panel", id, keepMounted }: {
  title: ReactNode; hint?: ReactNode; badge?: ReactNode; icon?: string; actions?: ReactNode; children: ReactNode; defaultOpen?: boolean;
  open?: boolean; onToggle?: (open: boolean) => void; storeKey?: string; variant?: "panel" | "inline" | "section"; id?: string;
  keepMounted?: boolean }) {
  const [own, setOwn] = useState<boolean>(() => {
    const saved = storeKey ? localStorage.getItem(`nt-fold-${storeKey}`) : null;
    return saved === null ? defaultOpen : saved === "1";
  });
  const open = openProp ?? own;
  const toggle = () => {
    const next = !open;
    if (openProp === undefined) setOwn(next);
    if (storeKey) localStorage.setItem(`nt-fold-${storeKey}`, next ? "1" : "0");
    onToggle?.(next);
  };
  const bodyId = useRef(`fold-${Math.random().toString(36).slice(2, 9)}`).current;
  return (
    <section className={`collapse ${variant} ${open ? "is-open" : ""}`} id={id}>
      <div className="collapse-head">
        <button type="button" className="collapse-btn" aria-expanded={open} aria-controls={bodyId} onClick={toggle}>
          <span className={`chev ${open ? "open" : ""}`} aria-hidden="true"><Icon name="chev" size={14} /></span>
          {icon && <Icon name={icon} size={15} />}
          <span className="collapse-title">{title}</span>
          {badge}
          {hint && <span className="collapse-hint">{hint}</span>}
        </button>
        {actions && <span className="collapse-actions">{actions}</span>}
      </div>
      {(open || keepMounted) && <div className="collapse-body" id={bodyId} hidden={!open}>{children}</div>}
    </section>
  );
}

export interface TabItem { id: string; label: ReactNode; icon?: string; count?: number | string; dot?: string; href?: string }

const tabOrderKey = (key: string) => `nt-tab-order-${key}`;
/** Items in a saved order: saved ids first, in saved order; anything new keeps its default place after them. */
export function sortByOrder<T>(items: T[], saved: string[], idOf: (t: T) => string = (t: any) => t.id): T[] {
  if (!saved.length) return items;
  const rank = (t: T, i: number) => (saved.indexOf(idOf(t)) + 1) || 900 + i;
  return items.map((t, i) => [t, rank(t, i)] as const).sort((a, b) => a[1] - b[1]).map(([t]) => t);
}
/** The saved order for one tab strip, read once (for picking a first tab before the strip renders). */
export function savedTabOrder(key: string): string[] {
  try { const v = JSON.parse(localStorage.getItem(tabOrderKey(key)) || "[]"); return Array.isArray(v) ? v : []; } catch { return []; }
}
/** The first id of a tab strip in the user's order, for views that open on their first tab. */
export function firstTab(key: string, ids: string[]): string | undefined {
  return sortByOrder(ids, savedTabOrder(key), (x) => x)[0];
}
/** Saved tab order for one strip, remembered per page in localStorage (nt-tab-order-<key>). */
function useTabOrder(key?: string): [string[], (ids: string[]) => void] {
  const [saved, setSaved] = useState<string[]>(() => (key ? savedTabOrder(key) : []));
  useEffect(() => { if (key) setSaved(savedTabOrder(key)); }, [key]);
  const save = (ids: string[]) => {
    if (!key) return;
    if (ids.length) localStorage.setItem(tabOrderKey(key), JSON.stringify(ids)); else localStorage.removeItem(tabOrderKey(key));
    setSaved(ids);
  };
  return [saved, save];
}

/**
 * Standard tabs. Tabs with href are links; otherwise onChange is called.
 * Reorderable when given reorderKey (the order is saved per page) or onMove (the caller keeps the order):
 * drag a tab, press Alt+Left/Right/Home/End on it, or right-click it (or Shift+F10) for Move and Reset tab order.
 */
export function Tabs({ items, value, onChange, label, reorderKey, onMove, onReset, customized, className = "page-tabs" }: {
  items: TabItem[]; value: string; onChange?: (id: string) => void; label?: string;
  reorderKey?: string; onMove?: (id: string, toIndex: number) => void; onReset?: () => void; customized?: boolean; className?: string }) {
  const [saved, save] = useTabOrder(reorderKey);
  const shown = reorderKey ? sortByOrder(items, saved) : items;
  const move = reorderKey
    ? (id: string, to: number) => {
        const ids = shown.map((t) => t.id).filter((x) => x !== id);
        ids.splice(to, 0, id);
        // keep the place of saved tabs that are not showing right now (some views only show tabs that have data)
        save([...ids, ...saved.filter((x) => !ids.includes(x))]);
      }
    : onMove;
  const reset = reorderKey ? () => save([]) : onReset;
  const isCustom = reorderKey ? shown.some((t, i) => t.id !== items[i].id) : !!customized;
  const canMove = !!move && shown.length > 1;

  const [drag, setDrag] = useState<string | null>(null);
  const [over, setOver] = useState<{ id: string; after: boolean } | null>(null);
  const [menu, setMenu] = useState<{ id: string; x: number; y: number } | null>(null);
  const els = useRef(new Map<string, HTMLElement>());
  const focusAfter = useRef<string | null>(null);
  useEffect(() => {
    if (focusAfter.current) { els.current.get(focusAfter.current)?.focus(); focusAfter.current = null; }
  });
  useEffect(() => {
    if (!menu) return;
    const close = (e: Event) => { if (!(e.target as HTMLElement).closest?.(".tabmenu")) setMenu(null); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") { e.preventDefault(); focusAfter.current = menu.id; setMenu(null); } };
    addEventListener("mousedown", close); addEventListener("keydown", esc); addEventListener("scroll", close, true); addEventListener("resize", close);
    return () => { removeEventListener("mousedown", close); removeEventListener("keydown", esc); removeEventListener("scroll", close, true); removeEventListener("resize", close); };
  }, [menu]);

  const moveTo = (id: string, to: number) => {
    const from = shown.findIndex((t) => t.id === id);
    const target = Math.max(0, Math.min(to, shown.length - 1));
    focusAfter.current = id;
    if (from !== target) move!(id, target);
  };
  const openMenu = (id: string, x: number, y: number) => setMenu({ id, x: Math.min(x, innerWidth - 230), y: Math.max(8, Math.min(y, innerHeight - 240)) });

  const reorderProps = (id: string, i: number) => !canMove ? {} : {
    draggable: true,
    title: "Drag to reorder. Right-click for more.",
    onDragStart: (e: any) => { setDrag(id); e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", id); },
    onDragEnd: () => { setDrag(null); setOver(null); },
    onDragOver: (e: any) => {
      if (!drag) return;
      e.preventDefault(); e.dataTransfer.dropEffect = "move";
      const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
      const after = e.clientX > r.left + r.width / 2;
      if (over?.id !== id || over.after !== after) setOver({ id, after });
    },
    onDrop: (e: any) => {
      e.preventDefault();
      if (drag && drag !== id) {
        const from = shown.findIndex((t) => t.id === drag);
        moveTo(drag, i + (over?.id === id && over.after ? 1 : 0) - (from < i ? 1 : 0));
      }
      setDrag(null); setOver(null);
    },
    onKeyDown: (e: any) => {
      if (e.altKey && !e.ctrlKey && !e.metaKey) {
        const to = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: shown.length - 1 }[e.key as string];
        if (to !== undefined) { e.preventDefault(); moveTo(id, to); }
      } else if ((e.shiftKey && e.key === "F10") || e.key === "ContextMenu") {
        e.preventDefault();
        const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
        openMenu(id, r.left, r.bottom + 4);
      }
    },
    onContextMenu: (e: any) => { e.preventDefault(); openMenu(id, e.clientX, e.clientY); },
  };

  const strip = (
    <div className={`tabs ${reorderKey || onMove ? "" : className}`} role="tablist" aria-label={label}>
      {shown.map((t, i) => {
        const inner = <>{t.icon && <Icon name={t.icon} size={15} />}{t.label}{t.count !== undefined && <span className="muted">{t.count}</span>}
          {t.dot && <span className="tooldot" title={t.dot} />}</>;
        const cls = [t.id === value ? "on" : "", drag === t.id ? "dragging" : "", over?.id === t.id && drag !== t.id ? (over.after ? "drop-after" : "drop-before") : ""].filter(Boolean).join(" ");
        const common = { key: t.id, role: "tab", "aria-selected": t.id === value, className: cls || undefined,
          ref: (el: HTMLElement | null) => { if (el) els.current.set(t.id, el); else els.current.delete(t.id); }, ...reorderProps(t.id, i) };
        return t.href ? <a {...common} href={t.href}>{inner}</a> : <button type="button" {...common} onClick={() => onChange?.(t.id)}>{inner}</button>;
      })}
    </div>
  );
  if (!move) return strip;

  const mi = menu ? shown.findIndex((t) => t.id === menu.id) : -1;
  const act = (fn: () => void) => () => { setMenu(null); fn(); };
  const doReset = () => { focusAfter.current = menu?.id ?? value; reset?.(); };
  return (
    <div className={`tabbar ${className}`}>
      {strip}
      {isCustom && reset && (
        <button type="button" className="iconbtn sm tabreset" onClick={reset} title="Reset tab order" aria-label={label ? `Reset ${label} tab order` : "Reset tab order"}>
          <Icon name="refresh" size={14} />
        </button>
      )}
      {menu && mi >= 0 && createPortal(
        <div className="popover addrmenu rowmenu tabmenu" role="menu" aria-label="Tab order" style={{ position: "fixed", left: menu.x, top: menu.y }}
          onMouseDown={(e) => e.stopPropagation()}>
          <div className="pop-head ellipsis">{shown[mi].label}</div>
          {([["back", "Move left", mi - 1, mi === 0], ["arrow", "Move right", mi + 1, mi === shown.length - 1],
             ["back", "Move to start", 0, mi === 0], ["arrow", "Move to end", shown.length - 1, mi === shown.length - 1]] as const).map(([icon, text, to, off]) => (
            <button key={text} type="button" role="menuitem" className="menuitem" disabled={off} onClick={act(() => moveTo(menu.id, to))}>
              <Icon name={icon} size={15} />{text}</button>
          ))}
          <button type="button" role="menuitem" className="menuitem" disabled={!isCustom || !reset} onClick={act(doReset)}>
            <Icon name="refresh" size={15} />Reset tab order</button>
        </div>, document.body)}
    </div>
  );
}

/** The page template: title and one-line subtitle on the left, a command bar on the right, tabs underneath.
 *  `eyebrow` is a small line above the title (a tool page's "back to its section" link), and `compact`
 *  tightens the spacing so a tool page spends its height on settings and results rather than on headings. */
export function PageHead({ title, sub, children, icon, tabs, badges, eyebrow, compact }: { title: ReactNode; sub?: ReactNode; children?: ReactNode; icon?: string;
  tabs?: ReactNode; badges?: ReactNode; eyebrow?: ReactNode; compact?: boolean }) {
  return (
    <div className={`pagehead-wrap${compact ? " compact" : ""}`}>
      <div className="pagehead">
        {icon && <Tile icon={icon} size={compact ? 36 : 40} tone="accent" />}
        <div className="ph-text">{eyebrow && <div className="ph-eyebrow">{eyebrow}</div>}<div className="row wrap" style={{ gap: 10 }}><h1>{title}</h1>{badges}</div>{sub && <p>{sub}</p>}</div>
        <div className="actions">{children}</div>
      </div>
      {tabs}
    </div>
  );
}

const RANGES = [{ value: "3600", label: "1 hour" }, { value: "21600", label: "6 hours" }, { value: "86400", label: "24 hours" }, { value: "604800", label: "7 days" }];
/** One time range shared by every history view, remembered between visits. */
export function useTimeRange(): [string, (v: string) => void] {
  const [v, setV] = useState(() => localStorage.getItem("nt-time-range") || "3600");
  useEffect(() => {
    const f = () => setV(localStorage.getItem("nt-time-range") || "3600");
    addEventListener("nt-time-range", f);
    return () => removeEventListener("nt-time-range", f);
  }, []);
  return [v, (x: string) => { localStorage.setItem("nt-time-range", x); dispatchEvent(new Event("nt-time-range")); }];
}
export function TimeRange() {
  const [v, set] = useTimeRange();
  return (
    <label className="timerange" title="Time range for every chart">
      <Icon name="history" size={15} />
      <select value={v} onChange={(e) => set(e.target.value)} aria-label="Time range">
        {RANGES.map((r) => <option key={r.value} value={r.value}>Last {r.label}</option>)}
      </select>
    </label>
  );
}

export function Segmented({ items, value, onChange }: { items: { value: string; label: string }[]; value: string; onChange: (v: string) => void }) {
  return (
    <div className="seg" role="tablist">
      {items.map((i) => (
        <button key={i.value} role="tab" aria-selected={i.value === value} className={i.value === value ? "on" : ""} onClick={() => onChange(i.value)}>
          {i.label}
        </button>
      ))}
    </div>
  );
}

export function FilterChip({ label, on, icon, count, onClick }: { label: string; on?: boolean; icon?: string; count?: number; onClick?: () => void }) {
  return (
    <button type="button" className={`fchip ${on ? "on" : ""}`} onClick={onClick} aria-pressed={!!on}>
      {icon && <Icon name={icon} size={14} />}{label}{count !== undefined && <span className={on ? "" : "muted"}>{count}</span>}
    </button>
  );
}

/** How strong a signal is: Wi-Fi as Windows' percent, Bluetooth and estimates as dBm.
 *  Wi-Fi: 66% and up is strong (about -67 dBm, enough for calls and video), 40 to 65% fair, under 40% weak.
 *  dBm: -67 and up strong, -68 to -80 fair, under -80 weak (Bluetooth LE: -70 and -85). */
export type SignalLevel = "ok" | "warn" | "bad";
export function signalLevel(v: number | string | null | undefined, unit?: "pct" | "dbm", ble = false): SignalLevel | null {
  if (v === null || v === undefined || v === "") return null;
  const text = String(v).replace("\u2212", "-");
  const n = parseFloat(text.replace(/[^\d.-]/g, ""));
  if (!isFinite(n)) return null;
  const u = unit || (/%/.test(text) ? "pct" : /dbm/i.test(text) || n < 0 ? "dbm" : "pct");
  if (u === "pct") return n >= 66 ? "ok" : n >= 40 ? "warn" : "bad";
  const [strong, fair] = ble ? [-70, -85] : [-67, -80];
  return n >= strong ? "ok" : n >= fair ? "warn" : "bad";
}
const SIGNAL_WORD: Record<SignalLevel, string> = { ok: "Strong", warn: "Fair", bad: "Weak" };

/** A signal value with a green, yellow or red dot in front; the dot's meaning is also in the tooltip and for screen readers. */
export function Signal({ value, unit, ble, children }: { value: number | string | null | undefined; unit?: "pct" | "dbm"; ble?: boolean; children?: ReactNode }) {
  const level = signalLevel(value, unit, ble);
  if (!level) return <span className="muted">{children ?? "—"}</span>;
  const text = children ?? (typeof value === "number" ? (unit === "dbm" ? `${value} dBm` : `${value}%`) : String(value));
  return (
    <span className="signal nowrap" title={`${SIGNAL_WORD[level]} signal`}>
      <span className={`sigdot ${level}`} aria-hidden="true" />
      <span className="mono">{text}</span><span className="sr-only"> ({SIGNAL_WORD[level].toLowerCase()})</span>
    </span>
  );
}

export function Bars({ rssi }: { rssi: number | null }) {
  if (rssi === null || rssi === undefined) return <span className="muted">—</span>;
  const n = rssi >= -50 ? 4 : rssi >= -60 ? 3 : rssi >= -70 ? 2 : 1;
  const level = signalLevel(rssi, "dbm") as SignalLevel;
  return (
    <span className="row nowrap" style={{ gap: 8, flexWrap: "nowrap" }} title={`${SIGNAL_WORD[level]} signal`}>
      <span style={{ display: "inline-flex", alignItems: "flex-end", gap: 2, height: 14 }} aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <span key={i} style={{ width: 3, height: 5 + i * 3, borderRadius: 1, background: i < n ? `var(--${level})` : "var(--border2)" }} />
        ))}
      </span>
      <span className="mono nowrap">{`\u2212${Math.abs(rssi)}\u00a0dBm`}</span>
    </span>
  );
}

export function Empty({ icon, title, children }: { icon: string; title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <Tile icon={icon} size={44} tone="accent" />
      <h3>{title}</h3>
      <div>{children}</div>
    </div>
  );
}

export function Search({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <label className="filter">
      <Icon name="search" size={14} />
      <input type="search" aria-label={placeholder} placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

export function deviceIcon(d: { kind: string | null; mediums: string[]; vendor: string | null; extra?: any }): string {
  const k = (d.kind || "").toLowerCase();
  const v = (d.vendor || "").toLowerCase();
  if (k.includes("wi-fi")) return "wifi";
  if (k.includes("bluetooth") || d.mediums.some((m) => m.startsWith("Bluetooth"))) return "bluetooth";
  const ann = JSON.stringify(d.extra?.announced || []).toLowerCase();
  if (ann.includes("printer")) return "printer";
  if (v.includes("synology") || v.includes("qnap")) return "nas";
  if (v.includes("raspberry") || v.includes("espressif")) return "chip";
  if (v.includes("ubiquiti") || v.includes("netgear") || v.includes("tp-link")) return "router";
  return "devices";
}

/** The device's own name (given, host name or Bluetooth product), or null when only an address is known. */
export function realName(d: { name: string | null; hostname: string | null; bt_address: string | null; kind?: string | null; extra?: any }): string | null {
  const product = d.bt_address && d.kind && d.kind !== "Bluetooth LE device" ? d.kind : null;
  return d.name || d.hostname || product || upnpName(d.extra?.fingerprint?.ssdp) || null;
}

/** The name a device gives itself over UPnP (found by Investigate): its friendly name, else maker and model. */
export function upnpName(u: any): string | null {
  if (!u) return null;
  if (u.friendlyName) return String(u.friendlyName);
  if (!u.modelName) return null;
  const maker = String(u.manufacturer || "").split(" ")[0];
  return !maker || String(u.modelName).toLowerCase().startsWith(maker.toLowerCase()) ? String(u.modelName) : `${maker} ${u.modelName}`;
}

/** Whether an IPv4 address is inside a network written as a.b.c.d/nn. */
export function inCidr(ip: string | null | undefined, cidr: string | null | undefined): boolean {
  if (!ip || !cidr || !cidr.includes("/")) return false;
  const n = (a: string) => a.split(".").reduce((s, x) => s * 256 + (+x >>> 0), 0);
  const [base, bits] = cidr.split("/");
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || !/^\d+\.\d+\.\d+\.\d+$/.test(base)) return false;
  const size = 2 ** (32 - Math.max(0, Math.min(32, +bits)));
  return Math.floor(n(ip) / size) === Math.floor(n(base) / size);
}

export function deviceName(d: { name: string | null; hostname: string | null; ip: string | null; bt_address: string | null; bssid: string | null; kind?: string | null; extra?: any }) {
  return realName(d) || d.ip || d.bt_address || d.bssid || "Unnamed device";
}

/** Dialog focus: move focus inside when it opens, keep Tab inside, close on Escape, and give focus back when it closes. */
export function useDialog(onClose: () => void, canClose = true): RefObject<HTMLDivElement> {
  const ref = useRef<HTMLDivElement>(null);
  const close = useRef(onClose); close.current = onClose;
  const ok = useRef(canClose); ok.current = canClose;
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    const focusables = () => [...(ref.current?.querySelectorAll<HTMLElement>("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])") || [])]
      .filter((el) => !(el as any).disabled);
    setTimeout(() => (focusables()[0] || ref.current)?.focus(), 0);
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" && ok.current) { e.stopPropagation(); close.current(); return; }
      if (e.key !== "Tab") return;
      const f = focusables();
      if (!f.length) return;
      const i = f.indexOf(document.activeElement as HTMLElement);
      if (e.shiftKey && i <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && i === f.length - 1) { e.preventDefault(); f[0].focus(); }
    };
    addEventListener("keydown", key, true);
    return () => { removeEventListener("keydown", key, true); before?.focus?.(); };
  }, []);
  return ref;
}

/** Stops one broken view from blanking the whole app: shows what failed and a button to try again. */
export class ErrorBoundary extends Component<{ children: ReactNode; label?: string; page?: boolean }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidCatch(error: Error, info: ErrorInfo) { console.error("NetworkTools view failed", error, info.componentStack); }
  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const details = `${error.name}: ${error.message}\n${(error.stack || "").split("\n").slice(1, 6).join("\n")}`;
    return (
      <div className={this.props.page ? "page" : ""}>
        <div className="card viewfail" role="alert">
          <Tile icon="alert" tone="warn" size={36} />
          <div className="stack grow">
            <b>{this.props.label || "This page"} could not be shown</b>
            <span className="muted" style={{ fontSize: 13 }}>Something in the data did not match what the view expected. The rest of NetworkTools still works.</span>
            <span className="mono muted ellipsis" style={{ fontSize: 12 }} title={details}>{error.message}</span>
          </div>
          <div className="row" style={{ gap: 8 }}>
            <Btn sm icon="copy" onClick={() => navigator.clipboard?.writeText(details)}>Copy details</Btn>
            <Btn sm kind="primary" icon="refresh" onClick={() => this.setState({ error: null })}>Try again</Btn>
          </div>
        </div>
      </div>
    );
  }
}
