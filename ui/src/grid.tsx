import { Fragment, ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { load, useApp } from "./App";
import { Icon } from "./icons";
import { Search } from "./ui";

export interface Col<R = any> {
  key: string; label: string; num?: boolean; mono?: boolean; hidden?: boolean; width?: number | string;
  render?: (r: R) => ReactNode; value?: (r: R) => string | number | null | undefined;
  addr?: "ip" | "mac" | "host" | false; // adds the ⋯ menu (Investigate, Ping, Trace, Connect, Copy)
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

/** The same actions Ctrl+K offers, on any address in any table. */
export function AddrMenu({ value, kind }: { value: string; kind?: "ip" | "mac" | "host" | null }) {
  const { runTool, go, toast } = useApp();
  const [pos, setPos] = useState<{ x: number; y: number } | null>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const k = kind || addrKind(value);
  useEffect(() => {
    if (!pos) return;
    const close = (e: Event) => { if (!(e.target as HTMLElement).closest?.(".addrmenu")) setPos(null); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setPos(null); };
    addEventListener("mousedown", close); addEventListener("keydown", esc); addEventListener("scroll", close, true);
    return () => { removeEventListener("mousedown", close); removeEventListener("keydown", esc); removeEventListener("scroll", close, true); };
  }, [pos]);
  if (!k) return null;
  const v = value.trim();
  const act = (f: () => void) => () => { setPos(null); f(); };
  const items: [string, string, () => void][] = k === "mac" ? [
    ["tag", "Look up the maker", () => runTool("mac_vendor", { mac: v })],
  ] : [
    ["investigate", "Host dossier", () => go(`investigate/${encodeURIComponent(v)}`)],
    ["pulse", "Ping", () => runTool("ping", { host: v })],
    ["route", "Traceroute", () => runTool("traceroute", { host: v })],
    ...(k === "ip" ? [["scan", "Port scan", () => runTool("port_scan", { target: v })] as [string, string, () => void]] : []),
    ["connect", "Connect", () => go(`connect/${encodeURIComponent(v)}`)],
  ];
  items.push(["copy", "Copy", () => { navigator.clipboard.writeText(v); toast(`Copied ${v}`); }]);
  return (
    <>
      <button ref={btn} type="button" className="iconbtn sm addrbtn" aria-label={`Actions for ${v}`} aria-haspopup="menu" aria-expanded={!!pos}
        onClick={(e) => { e.stopPropagation(); const r = btn.current!.getBoundingClientRect(); setPos(pos ? null : { x: Math.min(r.left, innerWidth - 210), y: r.bottom + 4 }); }}>
        <Icon name="more" size={14} />
      </button>
      {pos && createPortal(
        <div className="popover addrmenu" role="menu" style={{ position: "fixed", left: pos.x, top: Math.min(pos.y, innerHeight - 260) }} onMouseDown={(e) => e.stopPropagation()}>
          <div className="pop-head mono">{v}</div>
          {items.map(([icon, label, f]) => (
            <button key={label} type="button" role="menuitem" className="menuitem" onClick={act(f)}><Icon name={icon} size={15} />{label}</button>
          ))}
        </div>, document.body)}
    </>
  );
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

/** One grid for every table: sortable columns, column chooser, sticky header, search, CSV export, row actions. */
export function DataGrid<R = any>({ id, cols, rows, title, search, empty = "Nothing found", onRowClick, rowKey, selected, maxHeight, live, toolbar, rowClass, detail, pageSize = 500, noun = ["row", "rows"] }: {
  id: string; cols: Col<R>[]; rows: R[]; title?: ReactNode; search?: boolean; empty?: ReactNode; onRowClick?: (r: R) => void;
  rowKey?: (r: R, i: number) => string | number; selected?: (r: R) => boolean; maxHeight?: number; live?: boolean; toolbar?: ReactNode; rowClass?: (r: R) => string;
  detail?: (r: R) => ReactNode; pageSize?: number; // detail: click a row to show more under it
  noun?: [string, string]; // what a row is, for the count ("device", "devices")
}) {
  const [prefs, setPrefs] = useState<{ hidden: string[]; sort?: [string, 1 | -1] }>(() => load(`nt-grid-${id}`, { hidden: cols.filter((c) => c.hidden).map((c) => c.key) }));
  useEffect(() => { localStorage.setItem(`nt-grid-${id}`, JSON.stringify(prefs)); }, [id, prefs]);
  const [q, setQ] = useState("");
  const [chooser, setChooser] = useState(false);
  const [open, setOpen] = useState<R | null>(null);
  const [limit, setLimit] = useState(pageSize);
  const shown = cols.filter((c) => !prefs.hidden.includes(c.key));
  const needle = q.trim().toLowerCase();
  const view = useMemo(() => {
    let out = needle ? rows.filter((r) => cols.some((c) => cellText(c, r).toLowerCase().includes(needle))) : rows;
    const s = prefs.sort;
    const sc = s && cols.find((c) => c.key === s[0]);
    if (s && sc) out = [...out].sort((a, b) => cmp(cellText(sc, a), cellText(sc, b)) * s[1]);
    return out;
  }, [rows, cols, needle, prefs.sort]);
  const sortBy = (k: string) => setPrefs((p) => ({ ...p, sort: p.sort?.[0] !== k ? [k, 1] : p.sort[1] === 1 ? [k, -1] : undefined }));
  const exportCsv = () => download(`${id}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.csv`, toCsv(shown, view));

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
            <button type="button" className="iconbtn sm" title="Choose columns" aria-label="Choose columns" aria-expanded={chooser} onClick={() => setChooser(!chooser)}><Icon name="columns" size={15} /></button>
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
          <button type="button" className="iconbtn sm" title="Export as CSV" aria-label="Export as CSV" onClick={exportCsv} disabled={!view.length}><Icon name="download" size={15} /></button>
        </span>
      </div>}
      <div className="tablebox"><div className="scroll" style={maxHeight ? { maxHeight } : undefined}><table className="t sticky">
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
          {view.slice(0, limit).map((r, i) => (
            <Fragment key={rowKey ? rowKey(r, i) : i}>
            <tr className={`${onRowClick || detail ? "clickable" : ""} ${selected?.(r) || open === r ? "sel" : ""} ${rowClass?.(r) || ""}`}
              onClick={onRowClick ? () => onRowClick(r) : detail ? () => setOpen(open === r ? null : r) : undefined}
              aria-expanded={detail ? open === r : undefined}>
              {shown.map((c) => {
                const text = cellText(c, r);
                const kind = c.addr === false ? null : c.addr || (ADDR_KEY.test(c.key) ? addrKind(text) : null);
                const content = c.render ? c.render(r) : text || "—";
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
      {view.length > limit && <div style={{ padding: 10 }}><button type="button" className="btn sm" onClick={() => setLimit(limit + 1000)}>Show more ({(view.length - limit).toLocaleString()} left)</button></div>}
      </div></div>
    </div>
  );
}

export interface MenuItem { icon: string; label: string; onClick: () => void; disabled?: boolean; title?: string; danger?: boolean }

/** A ⋯ menu for one row of a grid: actions on the thing the row is about (not on an address; that is AddrMenu). */
export function RowMenu({ label, head, items, text, icon }: { label: string; head?: string; items: MenuItem[]; text?: string; icon?: string }) {
  const [pos, setPos] = useState<{ x: number; y: number } | null>(null);
  const btn = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!pos) return;
    const close = (e: Event) => { if (!(e.target as HTMLElement).closest?.(".rowmenu")) setPos(null); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") { setPos(null); btn.current?.focus(); } };
    addEventListener("mousedown", close); addEventListener("keydown", esc); addEventListener("scroll", close, true);
    return () => { removeEventListener("mousedown", close); removeEventListener("keydown", esc); removeEventListener("scroll", close, true); };
  }, [pos]);
  const height = 44 + items.length * 38;
  return (
    <>
      <button ref={btn} type="button" className={text ? "btn sm" : "iconbtn sm addrbtn"} aria-label={label} aria-haspopup="menu" aria-expanded={!!pos}
        onClick={(e) => { e.stopPropagation(); const r = btn.current!.getBoundingClientRect(); setPos(pos ? null : { x: Math.min(text ? r.right - 230 : r.left, innerWidth - 230), y: r.bottom + 4 }); }}>
        {text ? <>{icon && <Icon name={icon} size={15} />}{text}<Icon name="down" size={13} /></> : <Icon name="more" size={14} />}
      </button>
      {pos && createPortal(
        <div className="popover addrmenu rowmenu" role="menu" aria-label={label} style={{ position: "fixed", left: pos.x, top: Math.max(8, Math.min(pos.y, innerHeight - height)) }}
          onMouseDown={(e) => e.stopPropagation()} onClick={(e) => e.stopPropagation()}>
          {head && <div className="pop-head ellipsis">{head}</div>}
          {items.map((it) => (
            <button key={it.label} type="button" role="menuitem" className={`menuitem ${it.danger ? "danger" : ""}`} disabled={it.disabled} title={it.title}
              onClick={() => { setPos(null); it.onClick(); }}><Icon name={it.icon} size={15} />{it.label}</button>
          ))}
        </div>, document.body)}
    </>
  );
}
