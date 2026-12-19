import { ReactNode, useEffect, useRef, useState } from "react";
import { Icon } from "./icons";
import { ctxMenu, MenuEntry, MenuSpec } from "./menu";

/* Panels the person arranges themselves, in two columns (Overview's left pane and right rail).
 * Drag a panel by its header, within a column or across to the other one; press Alt+Up/Down/Home/End on a header, or
 * Alt+Left/Right to send it to the other side; or right-click the header for Move up/down/top/bottom, Move to left/right
 * side, Collapse and Reset layout. Layout and collapsed panels are saved in localStorage (nt-panels-<key>,
 * nt-panels-<key>-closed). Native Windows app: the header menu is the natural right-click menu. */

export type Side = "left" | "right";
export interface PanelDef {
  id: string;
  title: string;
  /** Right side of the header: a count, a link to the detail view, a state pill. */
  extra?: ReactNode;
  /** Extra items for the header's right-click menu, shown above the layout items (Open the detail view...). */
  menu?: MenuEntry[];
  body: ReactNode;
  /** Body padding: "list" for rows that carry their own padding (default), "box" for free content, "flush" for none. */
  pad?: "list" | "box" | "flush";
  /** Not shown right now (no data yet, or the right rail is showing a device). It keeps its place. */
  hidden?: boolean;
}
type Layout = Record<Side, string[]>;

const read = (k: string): any => { try { return JSON.parse(localStorage.getItem(k) || "null"); } catch { return null; } };

/** Saved layout merged with the defaults: unknown ids dropped, new panels added to their default side. */
export function normalizeLayout(saved: any, defaults: Layout): Layout {
  const known = new Set([...defaults.left, ...defaults.right]);
  const seen = new Set<string>();
  const clean = (ids: any) => (Array.isArray(ids) ? ids : []).filter((x: any) => typeof x === "string" && known.has(x) && !seen.has(x) && seen.add(x));
  const out: Layout = { left: clean(saved?.left), right: clean(saved?.right) };
  (["left", "right"] as Side[]).forEach((s) => defaults[s].forEach((id) => { if (!seen.has(id)) { seen.add(id); out[s].push(id); } }));
  return out;
}

export function useBoard(storeKey: string, defaults: Layout) {
  const okey = `nt-panels-${storeKey}`, ckey = `${okey}-closed`;
  const [layout, setLayout] = useState<Layout>(() => normalizeLayout(read(okey), defaults));
  const [closed, setClosed] = useState<string[]>(() => { const v = read(ckey); return Array.isArray(v) ? v : []; });
  const [drag, setDrag] = useState<string | null>(null);
  const [over, setOver] = useState<{ id: string; after: boolean } | { side: Side } | null>(null);
  const isCustom = JSON.stringify(layout) !== JSON.stringify(normalizeLayout(null, defaults));
  const sideOf = (id: string): Side => (layout.left.includes(id) ? "left" : "right");
  const save = (l: Layout) => { localStorage.setItem(okey, JSON.stringify(l)); setLayout(l); };
  /** Put `id` at index `to` of `side`, counted among `visible` (the panels on screen in that column). */
  const place = (id: string, side: Side, to: number, visible: string[]) => {
    const l: Layout = { left: layout.left.filter((x) => x !== id), right: layout.right.filter((x) => x !== id) };
    const vis = visible.filter((x) => x !== id);
    const anchor = vis[Math.max(0, Math.min(to, vis.length))];  // insert before this one, or at the end
    const i = anchor ? l[side].indexOf(anchor) : l[side].length;
    l[side].splice(i < 0 ? l[side].length : i, 0, id);
    if (JSON.stringify(l) !== JSON.stringify(layout)) save(l);
  };
  const reset = () => { localStorage.removeItem(okey); setLayout(normalizeLayout(null, defaults)); };
  const toggle = (id: string) => { const v = closed.includes(id) ? closed.filter((x) => x !== id) : [...closed, id]; localStorage.setItem(ckey, JSON.stringify(v)); setClosed(v); };
  const visible = useRef<Record<Side, string[]>>({ left: [], right: [] });
  return { layout, closed, drag, setDrag, over, setOver, isCustom, sideOf, place, reset, toggle, visible };
}
export type Board = ReturnType<typeof useBoard>;

const label = (s: Side) => (s === "left" ? "left side" : "right side");

/** One column of the board. `panels` holds every panel definition (both sides); the column shows its own. */
export function PanelColumn({ board, side, panels, variant, title, children }: {
  board: Board; side: Side; panels: PanelDef[]; variant: "sec" | "rail"; title: string; children?: ReactNode }) {
  const { layout, closed, drag, setDrag, over, setOver, isCustom, place, reset, toggle } = board;
  const byId = new Map(panels.map((p) => [p.id, p]));
  const shown = layout[side].map((id) => byId.get(id)).filter((p): p is PanelDef => !!p && !p.hidden);
  const ids = shown.map((p) => p.id);
  board.visible.current[side] = ids;
  const other: Side = side === "left" ? "right" : "left";
  const heads = useRef(new Map<string, HTMLElement>());
  const focusAfter = useRef<string | null>(null);
  useEffect(() => { if (focusAfter.current && heads.current.has(focusAfter.current)) { heads.current.get(focusAfter.current)?.focus(); focusAfter.current = null; } });

  const moveTo = (id: string, to: number) => { focusAfter.current = id; place(id, side, to, ids); };
  const send = (id: string) => place(id, other, 0, board.visible.current[other]);
  const end = () => { setDrag(null); setOver(null); };

  const headMenu = (p: PanelDef, i: number): MenuSpec => ({ label: `${p.title} panel`, head: p.title, width: 240, items: [
    ...(p.menu || []), (p.menu || []).length ? "-" : null,
    { icon: closed.includes(p.id) ? "down" : "up", label: closed.includes(p.id) ? "Expand" : "Collapse", onClick: () => toggle(p.id) },
    "-",
    { icon: "up", label: "Move up", disabled: i === 0, onClick: () => moveTo(p.id, i - 1) },
    { icon: "down", label: "Move down", disabled: i === ids.length - 1, onClick: () => moveTo(p.id, i + 1) },
    { icon: "up", label: "Move to top", disabled: i === 0, onClick: () => moveTo(p.id, 0) },
    { icon: "down", label: "Move to bottom", disabled: i === ids.length - 1, onClick: () => moveTo(p.id, ids.length - 1) },
    { icon: side === "left" ? "arrow" : "back", label: `Move to ${label(other)}`, onClick: () => send(p.id) },
    "-",
    { icon: "refresh", label: "Reset layout", disabled: !isCustom, onClick: () => { focusAfter.current = p.id; reset(); } },
  ] });

  const dropOnColumn = !!drag && over && "side" in over && over.side === side;
  return (
    <div className={`ovp-col ovp-${variant} ${drag ? "ovp-dragging" : ""} ${dropOnColumn ? "drop-into" : ""}`} aria-label={title}
      onDragOver={(e) => { if (!drag) return; e.preventDefault(); e.dataTransfer.dropEffect = "move"; if (e.target === e.currentTarget && !(over && "side" in over && over.side === side)) setOver({ side }); }}
      onDrop={(e) => { e.preventDefault(); if (drag && over && "side" in over) place(drag, side, ids.length, ids); end(); }}>
      {children}
      {shown.map((p, i) => {
        const shut = closed.includes(p.id);
        const o = over && "id" in over && over.id === p.id && drag !== p.id ? over : null;
        const cls = ["ovp", drag === p.id ? "dragging" : "", o ? (o.after ? "drop-after" : "drop-before") : ""].filter(Boolean).join(" ");
        return (
          <section key={p.id} className={cls} aria-label={p.title}
            onDragOver={(e) => {
              if (!drag) return;
              e.preventDefault(); e.stopPropagation(); e.dataTransfer.dropEffect = "move";
              const r = e.currentTarget.getBoundingClientRect();
              const after = e.clientY > r.top + r.height / 2;
              if (!o || o.after !== after) setOver({ id: p.id, after });
            }}
            onDrop={(e) => {
              e.preventDefault(); e.stopPropagation();
              if (drag && drag !== p.id) {
                const from = ids.indexOf(drag);  // -1 when it comes from the other side
                place(drag, side, i + (o?.after ? 1 : 0) - (from >= 0 && from < i ? 1 : 0), ids);
              }
              end();
            }}>
            <div className="ovp-head" tabIndex={0} draggable title="Drag to move, also to the other side. Right-click for more."
              ref={(el) => { if (el) heads.current.set(p.id, el); else heads.current.delete(p.id); }}
              onDragStart={(e) => { setDrag(p.id); e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", p.id); }}
              onDragEnd={end}
              onKeyDown={(e) => {
                if (e.target !== e.currentTarget) return;
                if (e.altKey && !e.ctrlKey && !e.metaKey) {
                  if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
                    // always swallow Alt+Left/Right here, or WebView2 treats it as Back/Forward
                    e.preventDefault();
                    if ((e.key === "ArrowLeft") === (side === "right")) { focusAfter.current = p.id; send(p.id); }
                    return;
                  }
                  const to = ({ ArrowUp: i - 1, ArrowDown: i + 1, Home: 0, End: ids.length - 1 } as Record<string, number>)[e.key];
                  if (to !== undefined) { e.preventDefault(); moveTo(p.id, to); }
                } else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(p.id); }
              }}
              {...ctxMenu(() => headMenu(p, i))}>
              <span className="ovp-grip" aria-hidden="true"><Icon name="more" size={12} /></span>
              <h2 className="ovp-title">{p.title}</h2>
              <span className="ovp-extra" onClick={(e) => e.stopPropagation()}>{p.extra}</span>
              <button type="button" className={`ovp-fold ${shut ? "shut" : ""}`} aria-expanded={!shut} aria-label={shut ? `Expand ${p.title}` : `Collapse ${p.title}`}
                title={shut ? "Expand" : "Collapse"} onClick={() => toggle(p.id)}>
                <Icon name="chev" size={12} />
              </button>
            </div>
            {!shut && <div className={`ovp-body pad-${p.pad || "list"}`}>{p.body}</div>}
          </section>
        );
      })}
      {drag && <div className="ovp-dropzone" onDragOver={(e) => { e.preventDefault(); e.stopPropagation(); if (!dropOnColumn) setOver({ side }); }}
        onDrop={(e) => { e.preventDefault(); e.stopPropagation(); place(drag, side, ids.length, ids); end(); }}>Drop here</div>}
    </div>
  );
}
