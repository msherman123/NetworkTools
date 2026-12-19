import { Fragment, KeyboardEvent, MouseEvent, ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { load, useApp } from "./App";
import { post } from "./api";
import { fromField, kbdEvent, MenuEntry, MenuItem, MenuSpec, openMenu } from "./menu";
import { Icon } from "./icons";
import { Search } from "./ui";

export interface Col<R = any> {
  key: string; label: string; num?: boolean; mono?: boolean; hidden?: boolean; width?: number | string;
  render?: (r: R) => ReactNode; value?: (r: R) => string | number | null | undefined;
  addr?: "ip" | "mac" | "host" | false; // adds the ⋯ menu and right-click (Host dossier, Ping, Trace, Connect, Monitor, Copy)
}

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const MAC = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
export const addrKind = (v: string): "ip" | "mac" | "host" | null => {
  const s = v.trim();
  if (IPV4.test(s) || (s.includes(":") && /^[0-9a-f:]+$/i.test(s) && s.split(":").length > 2 && !MAC.test(s))) return "ip";
  if (MAC.test(s)) return "mac";
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(s) && !/^\d+(\.\d+)*$/.test(s)) return "host";
  return null;
};

/** The same actions Ctrl+K offers, for one address. Used by the ⋯ button and by right-click on the address. */
export function addrMenu(value: string, kind: "ip" | "mac" | "host" | null | undefined, app: ReturnType<typeof useApp>): MenuSpec | null {
  const k = kind || addrKind(value);
  if (!k) return null;
  const v = value.trim();
  const { runTool, go, toast } = app;
  const copy = () => { navigator.clipboard.writeText(v); toast(`Copied ${v}`); };
  if (k === "mac") return { label: `Actions for ${v}`, head: v, items: [
    { icon: "tag", label: "Look up the maker", onClick: () => runTool("mac_vendor", { mac: v }) },
    "-",
    { icon: "copy", label: "Copy", onClick: copy },
  ] };
  return { label: `Actions for ${v}`, head: v, items: [
    { icon: "investigate", label: "Host dossier", onClick: () => go(`investigate/${encodeURIComponent(v)}`) },
    { icon: "pulse", label: "Ping", onClick: () => runTool("ping", { host: v }) },
    { icon: "route", label: "Traceroute", onClick: () => runTool("traceroute", { host: v }) },
    k === "ip" && { icon: "scan", label: "Port scan", onClick: () => runTool("port_scan", { target: v }) },
    { icon: "connect", label: "Connect", onClick: () => go(`connect/${encodeURIComponent(v)}`) },
    { icon: "gauge", label: "Add to Monitor", title: "Ping it every 30 seconds and alert when it drops",
      onClick: () => post("/api/monitor", { name: "", host: v, kind: "ping", port: null, interval_s: 30, fail_after: 3 })
        .then(() => toast(`Monitoring ${v}. See Monitor.`)).catch((e) => toast(e.message, "bad")) },
    "-",
    { icon: "copy", label: "Copy", onClick: copy },
  ] };
}

/** The ⋯ button next to an address. Right-click on the address opens the same menu (see AddrContextMenus). */
export function AddrMenu({ value, kind }: { value: string; kind?: "ip" | "mac" | "host" | null }) {
  const app = useApp();
  const k = kind || addrKind(value);
  if (!k) return null;
  const v = value.trim();
  return (
    <button type="button" className="iconbtn sm addrbtn" aria-label={`Actions for ${v}`} aria-haspopup="menu" data-addr={v} data-kind={k}
      onClick={(e) => { e.stopPropagation(); const spec = addrMenu(v, k, app); if (spec) openMenu(spec, e.currentTarget, e.currentTarget); }}>
      <Icon name="more" size={16} />
    </button>
  );
}

/** The address under the pointer, if it sits in an address cell (one with a ⋯ AddrMenu button). */
export function addrAt(t: EventTarget | null): { value: string; kind: "ip" | "mac" | "host" } | null {
  const cell = (t as HTMLElement)?.closest?.(".addrcell");
  const b = cell?.querySelector<HTMLElement>("[data-addr]");
  return b ? { value: b.dataset.addr!, kind: b.dataset.kind as any } : null;
}

/** Rendered once in App: right-click on any address anywhere (tables, cards, hop lists) opens its menu. */
export function AddrContextMenus() {
  const app = useApp();
  const ref = useRef(app); ref.current = app;
  useEffect(() => {
    const f = (e: globalThis.MouseEvent) => {
      if (e.defaultPrevented || fromField(e.target)) return;
      const a = addrAt(e.target);
      const spec = a && addrMenu(a.value, a.kind, ref.current);
      if (!spec) return;
      e.preventDefault();
      const cell = (e.target as HTMLElement).closest<HTMLElement>(".addrcell")!;
      openMenu(spec, kbdEvent(e) ? cell : e, cell.querySelector<HTMLElement>("[data-addr]"));
    };
    addEventListener("contextmenu", f);
    return () => removeEventListener("contextmenu", f);
  }, []);
  return null;
}

const cellText = (c: Col, r: any): string => {
  const v = c.value ? c.value(r) : r[c.key];
  return v === null || v === undefined ? "" : String(v);
};
const cmp = (a: string, b: string) => {
  const na = Number(a.replace(/[^\d.-]/g, "")), nb = Number(b.replace(/[^\d.-]/g, ""));
  if (IPV4.test(a) && IPV4.test(b)) return a.split(".").reduce((s, x) => s * 256 + +x, 0) - b.split(".").reduce((s, x) => s * 256 + +x, 0);
  if (a !== "" && b !== "" && !isNaN(na) && !isNaN(nb) && /\d/.test(a) && /\d/.test(b)) return na - nb;
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
};

export function toCsv(cols: Col[], rows: any[]): string {
  const q = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
  return [cols.map((c) => q(c.label)).join(","), ...rows.map((r) => cols.map((c) => q(cellText(c, r))).join(","))].join("\r\n");
}
export function download(name: string, text: string, type = "text/csv") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const ADDR_KEY = /(^|_)(ip|address|addr|host|hostname|mac|bssid|remote|local_ip|target|gateway)$/i;

/** One grid for every table: sortable columns, column chooser, sticky header, search, CSV export, row actions.
 *  Right-click on a row: rowMenu if given, else the row's ⋯ RowMenu, else its buttons, address actions and Copy.
 *  Right-click on an address opens that address's menu instead. */
export function DataGrid<R = any>({ id, cols, rows, title, search, empty = "Nothing found", onRowClick, onRowDoubleClick, rowMenu, rowKey, selected, live, toolbar, rowClass, detail, pageSize = 500, noun = ["row", "rows"], subRows, forceOpen }: {
  id: string; cols: Col<R>[]; rows: R[]; title?: ReactNode; search?: boolean; empty?: ReactNode; onRowClick?: (r: R) => void;
  rowKey?: (r: R, i: number) => string | number; selected?: (r: R) => boolean; live?: boolean; toolbar?: ReactNode; rowClass?: (r: R) => string;
  detail?: (r: R) => ReactNode; pageSize?: number; // detail: click a row to show more under it
  noun?: [string, string]; // what a row is, for the count ("device", "devices")
  rowMenu?: (r: R) => MenuSpec | null; // right-click menu for a row
  onRowDoubleClick?: (r: R) => void;    // the row's main action (Connect for a device …)
  // a tree: a row with sub-rows gets a chevron and opens to show them (Processes groups one program's processes).
  // Clicking such a row opens or closes it; onRowClick is for the leaves. The rows sort inside each group.
  subRows?: (r: R) => R[] | null | undefined;
  forceOpen?: (r: R) => boolean; // keep a group open (it holds the selected row)
}) {
  const app = useApp();
  const [prefs, setPrefs] = useState<{ hidden: string[]; sort?: [string, 1 | -1] }>(() => load(`nt-grid-${id}`, { hidden: cols.filter((c) => c.hidden).map((c) => c.key) }));
  useEffect(() => { localStorage.setItem(`nt-grid-${id}`, JSON.stringify(prefs)); }, [id, prefs]);
  const [q, setQ] = useState("");
  const [chooser, setChooser] = useState(false);
  const [open, setOpen] = useState<R | null>(null);
  const [limit, setLimit] = useState(pageSize);
  const shown = cols.filter((c) => !prefs.hidden.includes(c.key));
  const needle = q.trim().toLowerCase();
  const [opened, setOpened] = useState<Set<string>>(() => new Set());
  const keyOf = (r: R, i: number) => String(rowKey ? rowKey(r, i) : i);
  const kids = (r: R) => { const k = subRows?.(r); return k && k.length ? k : null; };
  const view = useMemo(() => {
    const hit = (r: R) => cols.some((c) => cellText(c, r).toLowerCase().includes(needle));
    let out = needle ? rows.filter((r) => hit(r) || (kids(r) || []).some(hit)) : rows;
    const s = prefs.sort;
    const sc = s && cols.find((c) => c.key === s[0]);
    if (s && sc) out = [...out].sort((a, b) => cmp(cellText(sc, a), cellText(sc, b)) * s[1]);
    return out;
  }, [rows, cols, needle, prefs.sort]); // eslint-disable-line react-hooks/exhaustive-deps
  // the rows as drawn: each open group followed by its sub-rows (only the matching ones while filtering)
  const lines = useMemo(() => {
    const s = prefs.sort;
    const sc = s && cols.find((c) => c.key === s[0]);
    const out: { r: R; depth: 0 | 1; key: string; group: boolean; open: boolean; last?: boolean }[] = [];
    view.forEach((r, i) => {
      const key = keyOf(r, i);
      const ch = kids(r);
      const searchOpen = !!needle && !!ch && ch.some((x) => cols.some((c) => cellText(c, x).toLowerCase().includes(needle)));
      const open = !!ch && (opened.has(key) || !!forceOpen?.(r) || searchOpen);
      out.push({ r, depth: 0, key, group: !!ch, open });
      if (ch && open) {
        let list = searchOpen && !opened.has(key) ? ch.filter((x) => cols.some((c) => cellText(c, x).toLowerCase().includes(needle))) : ch;
        if (s && sc) list = [...list].sort((a, b) => cmp(cellText(sc, a), cellText(sc, b)) * s[1]);
        list.forEach((x, j) => out.push({ r: x, depth: 1, key: `${key}/${keyOf(x, j)}`, group: false, open: false, last: j === list.length - 1 }));
      }
    });
    return out;
  }, [view, opened, forceOpen, needle, prefs.sort, cols]); // eslint-disable-line react-hooks/exhaustive-deps
  const toggle = (key: string, want?: boolean) => setOpened((o) => {
    const n = new Set(o);
    if (want ?? !n.has(key)) n.add(key); else n.delete(key);
    return n;
  });
  const sortBy = (k: string) => setPrefs((p) => ({ ...p, sort: p.sort?.[0] !== k ? [k, 1] : p.sort[1] === 1 ? [k, -1] : undefined }));
  // a tree exports its leaves: the real rows, not the group totals
  const exportCsv = () => download(`${id}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.csv`,
    toCsv(shown, subRows ? view.flatMap((r) => kids(r) || [r]) : view));

  // a tiny table needs no count, column chooser or export: just its title, if it has one
  const small = rows.length <= 3 && !live && !search && !toolbar;
  return (
    <div className="grid-wrap">
      {small ? (title ? <div className="grid-bar"><span className="grid-title">{title}</span></div> : null) :
      <div className="grid-bar">
        {title && <span className="grid-title">{title}</span>}
        <span className="muted">{needle ? `${view.length} of ${rows.length}` : rows.length.toLocaleString()} {rows.length === 1 ? noun[0] : noun[1]}{live ? " so far" : ""}</span>
        <span className="grid-tools">
          {search && <Search value={q} onChange={setQ} placeholder="Filter rows" />}
          {toolbar}
          <span className="chooser-wrap">
            <button type="button" className="iconbtn sm" title="Choose columns" aria-label="Choose columns" aria-expanded={chooser} onClick={() => setChooser(!chooser)}><Icon name="columns" size={16} /></button>
            {chooser && (
              <div className="popover chooser" onMouseLeave={() => setChooser(false)}>
                <div className="pop-head">Columns</div>
                {cols.map((c) => (
                  <label key={c.key} className="check sm"><input type="checkbox" checked={!prefs.hidden.includes(c.key)}
                    disabled={shown.length === 1 && !prefs.hidden.includes(c.key)}
                    onChange={(e) => setPrefs((p) => ({ ...p, hidden: e.target.checked ? p.hidden.filter((x) => x !== c.key) : [...p.hidden, c.key] }))} />{c.label || c.key}</label>
                ))}
              </div>
            )}
          </span>
          <button type="button" className="iconbtn sm" title="Export as CSV" aria-label="Export as CSV" onClick={exportCsv} disabled={!view.length}><Icon name="download" size={16} /></button>
        </span>
      </div>}
      <div className="tablebox"><div className="scroll"><table className="t sticky">
        <thead><tr>{shown.map((c) => {
          const s = prefs.sort?.[0] === c.key ? prefs.sort[1] : 0;
          return (
            <th key={c.key} scope="col" className={c.num ? "num" : ""} style={c.width ? { width: c.width } : undefined} aria-sort={s === 1 ? "ascending" : s === -1 ? "descending" : "none"}>
              {c.label ? <button type="button" className="sortbtn" onClick={() => sortBy(c.key)}>{c.label}<span className="sortmark">{s === 1 ? "▲" : s === -1 ? "▼" : ""}</span></button> : null}
            </th>
          );
        })}</tr></thead>
        <tbody>
          {view.length === 0 && <tr><td colSpan={shown.length} className="muted">{needle ? "No rows match the filter" : empty}</td></tr>}
          {lines.slice(0, limit).map(({ r, depth, key, group, open: isOpen, last }) => (
            <Fragment key={key}>
            <tr className={`${onRowClick || detail || group ? "clickable" : ""} ${!group && (selected?.(r) || open === r) ? "sel" : ""} ${group ? "grouprow" : ""} ${depth ? "subrow" : ""} ${last ? "lastsub" : ""} ${rowClass?.(r) || ""}`}
              onClick={group ? () => toggle(key, !isOpen) : onRowClick ? () => onRowClick(r) : detail ? () => setOpen(open === r ? null : r) : undefined}
              aria-level={subRows ? depth + 1 : undefined}
              onDoubleClick={onRowDoubleClick ? (e) => { if (!(e.target as HTMLElement).closest("button, a, input")) onRowDoubleClick(r); } : undefined}
              tabIndex={onRowClick || detail || rowMenu || group ? 0 : undefined}
              onKeyDown={(e: KeyboardEvent<HTMLTableRowElement>) => {
                if (e.target !== e.currentTarget) return;
                // tree keys, as in Explorer: Right opens a group, Left closes it (or moves from a sub-row to its group)
                if (group && (e.key === "ArrowRight" || e.key === "ArrowLeft")) { e.preventDefault(); toggle(key, e.key === "ArrowRight"); return; }
                if (depth && e.key === "ArrowLeft") {
                  e.preventDefault();
                  let prev = e.currentTarget.previousElementSibling as HTMLElement | null;
                  while (prev && !prev.classList.contains("grouprow")) prev = prev.previousElementSibling as HTMLElement | null;
                  prev?.focus();
                  return;
                }
                if (e.key !== "Enter" && e.key !== " ") return;
                e.preventDefault();
                if (e.key === "Enter" && onRowDoubleClick && !onRowClick && !detail) onRowDoubleClick(r);
                else (e.currentTarget as HTMLElement).click();
              }}
              onContextMenu={(e: MouseEvent<HTMLTableRowElement>) => {
                if (fromField(e.target) || addrAt(e.target)) return; // an address has its own menu (AddrContextMenus)
                const tr = e.currentTarget;
                const spec = rowMenu?.(r) || rowMenuOf(tr) || fallbackMenu(tr, (e.target as HTMLElement).closest("td"), app);
                if (!spec) return;
                e.preventDefault();
                openMenu(spec, kbdEvent(e) ? (e.target as HTMLElement) : e, e.target as HTMLElement);
              }}
              aria-expanded={group ? isOpen : detail ? open === r : undefined}>
              {shown.map((c, ci) => {
                const text = cellText(c, r);
                const kind = c.addr === false ? null : c.addr || (ADDR_KEY.test(c.key) ? addrKind(text) : null);
                let content: ReactNode = c.render ? c.render(r) : text || "—";
                if (subRows && ci === 0) content = (
                  <span className="treecell">
                    {group ? <button type="button" className={`treechev ${isOpen ? "open" : ""}`} tabIndex={-1} aria-label={isOpen ? "Collapse" : "Expand"}
                      onClick={(e) => { e.stopPropagation(); toggle(key, !isOpen); }}><Icon name="chev" size={12} /></button>
                      : <span className={depth ? "treeindent" : "treechev-space"} />}
                    {content}
                  </span>);
                return (
                  <td key={c.key} className={`${c.num ? "num" : ""} ${c.mono || kind ? "mono" : ""} ${!c.render && text.length <= 18 ? "nowrap" : ""}`}>
                    {kind && text ? <span className="addrcell">{content}<AddrMenu value={text} kind={kind} /></span> : content}
                  </td>
                );
              })}
            </tr>
            {detail && open === r && <tr className="detailrow"><td colSpan={shown.length}>{detail(r)}</td></tr>}
            </Fragment>
          ))}
        </tbody>
      </table>
      {lines.length > limit && <div style={{ padding: 12 }}><button type="button" className="btn sm" onClick={() => setLimit(limit + 1000)}>Show more ({(lines.length - limit).toLocaleString()} left)</button></div>}
      </div></div>
    </div>
  );
}

export type { MenuItem } from "./menu";

/** Menus of RowMenu buttons, so right-click anywhere on their row opens the same items. */
const rowMenus = new WeakMap<HTMLElement, () => MenuSpec>();
export const rowMenuOf = (row: Element | null): MenuSpec | null => {
  const b = row?.querySelector<HTMLElement>("[data-rowmenu]");
  return b ? rowMenus.get(b)?.() || null : null;
};

/** A ⋯ menu for one row of a grid: actions on the thing the row is about (not on an address; that is AddrMenu).
 *  Right-click on the row (or Shift+F10 on it) opens the same menu. */
export function RowMenu({ label, head, items, text, icon }: { label: string; head?: string; items: MenuEntry[]; text?: string; icon?: string }) {
  const spec = (): MenuSpec => ({ label, head, items, width: 230 });
  const latest = useRef(spec); latest.current = spec;
  const btn = useRef<HTMLButtonElement>(null);
  useEffect(() => { const b = btn.current; if (b && !text) rowMenus.set(b, () => latest.current()); return () => { if (b) rowMenus.delete(b); }; }, [text]);
  return (
    <button ref={btn} type="button" className={text ? "btn sm" : "iconbtn sm addrbtn"} aria-label={label} aria-haspopup="menu" data-rowmenu={text ? undefined : ""}
      onClick={(e) => { e.stopPropagation(); openMenu(spec(), e.currentTarget, e.currentTarget); }}>
      {text ? <>{icon && <Icon name={icon} size={16} />}{text}<Icon name="down" size={13} /></> : <Icon name="more" size={16} />}
    </button>
  );
}

const BTN_ICON: [RegExp, string][] = [[/disconnect/i, "x"], [/connect/i, "connect"], [/pair/i, "plus"], [/remove|delete|forget/i, "trash"],
  [/stop|end|pause/i, "stop"], [/resume|start|run/i, "play"], [/check|refresh|rescan|again/i, "refresh"], [/open|show/i, "external"], [/gatt/i, "bluetooth"]];

/** A row with no menu of its own still gets one: its buttons, the actions for its first address, and Copy. */
function fallbackMenu(tr: HTMLElement, cell: HTMLElement | null, app: ReturnType<typeof useApp>): MenuSpec | null {
  const btns = [...tr.querySelectorAll<HTMLElement>("button, a[href]")].filter((b) => !b.closest(".addrcell") && !b.matches(".sortbtn, [data-rowmenu]"));
  const own: MenuItem[] = btns.map((b) => {
    const label = (b.getAttribute("aria-label") || b.textContent || b.title || "").trim();
    return label ? { icon: BTN_ICON.find(([re]) => re.test(label))?.[1] || "arrow", label, title: b.title || undefined,
      disabled: (b as HTMLButtonElement).disabled, onClick: () => b.click() } : null;
  }).filter(Boolean) as MenuItem[];
  const first = tr.querySelector<HTMLElement>("[data-addr]");
  const addr = first ? addrMenu(first.dataset.addr!, first.dataset.kind as any, app) : null;
  const cells = [...tr.children].map((td) => (td as HTMLElement).innerText.replace(/\s+/g, " ").trim());
  const cellText = cell?.innerText.replace(/\s+/g, " ").trim() || "";
  const { toast } = app;
  const items: MenuEntry[] = [
    ...own, "-",
    ...(addr ? [{ heading: first!.dataset.addr! } as MenuEntry, ...addr.items.filter((x) => !(x && typeof x === "object" && "label" in x && x.label === "Copy")), "-" as MenuEntry] : []),
    !!cellText && { icon: "copy", label: "Copy", title: cellText, onClick: () => { navigator.clipboard.writeText(cellText); toast("Copied"); } },
    { icon: "copy", label: "Copy row", onClick: () => { navigator.clipboard.writeText(cells.filter(Boolean).join("\t")); toast("Copied the row"); } },
  ];
  return { label: "Row actions", items, width: 240 };
}
