import { KeyboardEvent as RKeyboardEvent, MouseEvent as RMouseEvent, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./icons";

/** One context menu for the whole app: right-click, the ⋯ buttons, Shift+F10 and the Menu key all open this.
 *  The items are plain data, so the native Windows app can show the same menus with its own control. */
export interface MenuItem {
  icon?: string; label: string; onClick: () => void; disabled?: boolean; title?: string; danger?: boolean;
  checked?: boolean; // shows a tick (theme, Follow Windows …)
  hint?: string;     // short text on the right, such as a shortcut
}
/** "-" draws a separator; { heading } a small group title; falsy entries are skipped, so items can be written as `cond && {…}`. */
export type MenuEntry = MenuItem | "-" | { heading: string } | null | false | undefined | "" | 0;
export interface MenuSpec { label: string; head?: string; items: MenuEntry[]; width?: number }

interface Open extends MenuSpec { x: number; y: number; back: HTMLElement | null; keyboard: boolean }

let show: ((m: Open | null) => void) | null = null;
let current: Open | null = null;

const isItem = (e: MenuEntry): e is MenuItem => !!e && typeof e === "object" && "label" in e;

/** Open a menu at a point (a mouse event) or under an element (a button, or the focused row for the keyboard). */
export function openMenu(spec: MenuSpec, at: { clientX: number; clientY: number } | HTMLElement, back?: HTMLElement | null) {
  if (!show) return;
  const items = tidy(spec.items);
  if (!items.some(isItem)) return;
  let x: number, y: number, keyboard = false;
  if (at instanceof HTMLElement) {
    const r = at.getBoundingClientRect();
    x = r.left; y = r.bottom + 4; keyboard = true;
  } else { x = at.clientX; y = at.clientY; }
  const from = back !== undefined ? back : (document.activeElement as HTMLElement | null);
  show({ ...spec, items, x, y, back: from, keyboard });
}
export const closeMenu = () => show?.(null);
export const menuIsOpen = () => !!current;

/** Drop doubled, leading and trailing separators and empty entries. */
function tidy(items: MenuEntry[]): MenuEntry[] {
  const out: MenuEntry[] = [];
  for (const e of items) {
    if (!e) continue;
    if (e === "-" && (!out.length || out[out.length - 1] === "-")) continue;
    out.push(e);
  }
  while (out.length && (out[out.length - 1] === "-" || (typeof out[out.length - 1] === "object" && "heading" in (out[out.length - 1] as any)))) out.pop();
  return out;
}

/** Props for any element that should have a right-click menu. Shift+F10 and the Menu key reach it through MenuHost. */
export function ctxMenu(get: () => MenuSpec | null) {
  return {
    onContextMenu: (e: RMouseEvent) => {
      if (fromField(e.target)) return;
      const spec = get();
      if (!spec) return;
      e.preventDefault(); e.stopPropagation();
      openMenu(spec, kbdEvent(e) ? (e.currentTarget as HTMLElement) : e, e.currentTarget as HTMLElement);
    },
  };
}

/** Text boxes keep the browser's own menu (cut, copy, paste, spelling). */
export const fromField = (t: EventTarget | null) => !!(t as HTMLElement)?.closest?.("input, textarea, select, [contenteditable=true], .xterm");
/** A contextmenu event that MenuHost made for Shift+F10 or the Menu key. */
export const kbdEvent = (e: { nativeEvent?: Event } | Event) => !!((e as any).nativeEvent ?? e)[KBD];
const KBD = "__ntKeyboard";

/** Rendered once in App. Draws the open menu and turns Shift+F10 / the Menu key into a contextmenu event on the focused element. */
export function MenuHost() {
  const [m, setM] = useState<Open | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  useEffect(() => { show = (v) => { current = v; setM(v); setPos(null); }; return () => { show = null; current = null; }; }, []);

  // Shift+F10 and the Menu key: open the focused element's menu, as Windows does
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if (!((e.shiftKey && e.key === "F10") || e.key === "ContextMenu")) return;
      const el = document.activeElement as HTMLElement | null;
      if (!el || el === document.body || fromField(el) || el.closest(".ctxmenu")) return;
      e.preventDefault();
      const r = el.getBoundingClientRect();
      const ev = new MouseEvent("contextmenu", { bubbles: true, cancelable: true, clientX: r.left + Math.min(24, r.width / 2), clientY: r.bottom });
      (ev as any)[KBD] = true;
      el.dispatchEvent(ev);
    };
    addEventListener("keydown", f, true);
    return () => removeEventListener("keydown", f, true);
  }, []);

  // keep it on screen, then put focus in it (the first item when opened from the keyboard)
  useLayoutEffect(() => {
    if (!m || !box.current) return;
    const r = box.current.getBoundingClientRect();
    setPos({ left: Math.max(8, Math.min(m.x, innerWidth - r.width - 8)), top: m.y + r.height > innerHeight - 8 ? Math.max(8, m.y - r.height) : m.y });
  }, [m]);
  // once it is visible (a hidden element cannot take focus)
  useEffect(() => {
    if (!m || !pos || !box.current) return;
    const first = box.current.querySelector<HTMLButtonElement>(".menuitem:not(:disabled)");
    (m.keyboard && first ? first : box.current).focus({ preventScroll: true });
  }, [m, pos]);

  useEffect(() => {
    if (!m) return;
    const out = (e: Event) => { if (!box.current?.contains(e.target as Node)) close(false); };
    const away = () => close(false);
    // Esc closes it even if focus went elsewhere
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape" && !box.current?.contains(e.target as Node)) { e.preventDefault(); e.stopImmediatePropagation(); close(true); } };
    addEventListener("keydown", esc, true);
    addEventListener("mousedown", out, true); addEventListener("scroll", out, true); addEventListener("resize", away); addEventListener("blur", away);
    return () => { removeEventListener("keydown", esc, true); removeEventListener("mousedown", out, true); removeEventListener("scroll", out, true); removeEventListener("resize", away); removeEventListener("blur", away); };
  }, [m]); // eslint-disable-line react-hooks/exhaustive-deps

  const close = (refocus: boolean) => {
    const back = current?.back;
    show?.(null);
    if (refocus && back?.isConnected) back.focus({ preventScroll: true });
  };
  if (!m) return null;

  const keys = (e: RKeyboardEvent) => {
    const all = [...box.current!.querySelectorAll<HTMLButtonElement>(".menuitem:not(:disabled)")];
    const i = all.indexOf(document.activeElement as HTMLButtonElement);
    const to = (n: number) => { e.preventDefault(); all[(n + all.length) % all.length]?.focus(); };
    if (e.key === "ArrowDown") to(i + 1);
    else if (e.key === "ArrowUp") to(i < 0 ? all.length - 1 : i - 1);
    else if (e.key === "Home") to(0);
    else if (e.key === "End") to(all.length - 1);
    else if (e.key === "Escape" || (e.shiftKey && e.key === "F10") || e.key === "ContextMenu") { e.preventDefault(); e.stopPropagation(); close(true); }
    else if (e.key === "Tab") { e.preventDefault(); close(true); }
    else if (e.key.length === 1 && /\S/.test(e.key)) {
      // type a letter to jump to the next item starting with it
      const k = e.key.toLowerCase();
      const n = all.findIndex((b, j) => j > i && b.textContent!.trim().toLowerCase().startsWith(k));
      const hit = n >= 0 ? n : all.findIndex((b) => b.textContent!.trim().toLowerCase().startsWith(k));
      if (hit >= 0) to(hit);
    }
  };
  const run = (it: MenuItem) => { close(true); it.onClick(); };

  return createPortal(
    <div ref={box} className="popover ctxmenu" role="menu" aria-label={m.label} tabIndex={-1} onKeyDown={keys}
      style={{ position: "fixed", left: pos?.left ?? m.x, top: pos?.top ?? m.y, width: m.width, visibility: pos ? "visible" : "hidden" }}
      onContextMenu={(e) => e.preventDefault()}>
      {m.head && <div className="pop-head ellipsis" title={m.head}>{m.head}</div>}
      {m.items.map((it, i) => it === "-" ? <div key={i} className="menusep" role="separator" />
        : isItem(it) ? (
          <button key={i} type="button" role={it.checked === undefined ? "menuitem" : "menuitemcheckbox"} aria-checked={it.checked}
            className={`menuitem ${it.danger ? "danger" : ""}`} disabled={it.disabled} title={it.title} tabIndex={-1}
            onClick={() => run(it)}>
            <span className="mi-icon">{it.checked !== undefined ? (it.checked ? <Icon name="check" size={16} /> : null) : it.icon ? <Icon name={it.icon} size={16} /> : null}</span>
            <span className="grow ellipsis">{it.label}</span>
            {it.hint && <span className="mi-hint">{it.hint}</span>}
          </button>
        ) : it && "heading" in it ? <div key={i} className="menuhead">{it.heading}</div> : null)}
    </div>, document.body);
}
