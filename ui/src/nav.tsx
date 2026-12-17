import { useEffect, useRef, useSyncExternalStore } from "react";
import { Icon } from "./icons";

/**
 * Back navigation for detail views that live inside a page (a selected process, connection, device …).
 *
 * A page opens a "layer" while its detail is showing. Each layer
 *  - adds a step to the browser history, so the browser Back button, Alt+Left and mouse button 4 close it;
 *  - closes with Esc (App.tsx) and with the Back button at the top of the detail;
 *  - shows up as a breadcrumb, and clicking any breadcrumb before it closes it.
 * The URL itself does not change, so the page keeps its tab, filters and scroll position.
 */
interface Layer { id: number; label: string; close: () => void; entry: number | null }

let layers: Layer[] = [];
let snapshot: readonly { id: number; label: string }[] = [];
let seq = 0;
let idx = 0;   // position of the current history entry, stamped into history.state.ntIdx
let skip = 0;  // popstate events caused by our own history.back()/go(), to ignore
const subs = new Set<() => void>();
const emit = () => { snapshot = layers.map((l) => ({ id: l.id, label: l.label })); subs.forEach((f) => f()); };

const stateIdx = (): number | null => (history.state && typeof history.state.ntIdx === "number" ? history.state.ntIdx : null);
const stateLayer = (): number | undefined => history.state?.ntLayer;

/** A history entry made by a hash link has no stamp yet: give it the next index. */
function stampNew() {
  if (stateIdx() !== null) return false;
  idx += 1;
  history.replaceState({ ntIdx: idx }, "");
  return true;
}

let started = false;
export function startBackNavigation() {
  if (started) return;
  started = true;
  const s = stateIdx();
  if (s === null) history.replaceState({ ...(history.state || {}), ntIdx: 0 }, ""); else idx = s;
  addEventListener("hashchange", stampNew);
  addEventListener("popstate", () => {
    if (stampNew()) return; // a new page from a hash link (some browsers fire popstate for it too)
    const to = stateIdx() ?? 0;
    const back = to < idx;
    idx = to;
    if (skip > 0) { skip -= 1; return; }
    // Back (or Alt+Left, mouse button 4): close every detail whose history step is now ahead of us
    const ahead = layers.filter((l) => l.entry !== null && l.entry > to);
    if (ahead.length) {
      layers = layers.filter((l) => !ahead.includes(l));
      emit();
      ahead.reverse().forEach((l) => l.close());
    }
    // a step left by a detail that has since closed (or a page you left): step over it so Back never "does nothing"
    const id = stateLayer();
    if (id !== undefined && !layers.some((l) => l.id === id)) { if (back) history.back(); else history.forward(); }
  });
}

function openLayer(label: string, close: () => void): number {
  const l: Layer = { id: ++seq, label, close, entry: null };
  layers = [...layers, l];
  emit();
  // wait a tick: React StrictMode mounts, unmounts and mounts again in development
  setTimeout(() => {
    if (!layers.includes(l)) return;
    idx += 1;
    l.entry = idx;
    history.pushState({ ntIdx: idx, ntLayer: l.id }, "");
  }, 0);
  return l.id;
}

/** The page closed its detail by itself (its X button, picking the same row, switching tabs, leaving the page). */
function releaseLayer(id: number) {
  const l = layers.find((x) => x.id === id);
  if (!l) return;
  layers = layers.filter((x) => x !== l);
  emit();
  if (l.entry !== null && stateLayer() === id) { skip += 1; history.back(); }
}

function relabel(id: number, label: string) {
  const l = layers.find((x) => x.id === id);
  if (l && l.label !== label) { l.label = label; emit(); }
}

/** Close the layer at position i and every layer above it (breadcrumbs, Back buttons). */
export function closeLayersFrom(i: number) {
  const gone = layers.slice(Math.max(0, i));
  if (!gone.length) return;
  layers = layers.slice(0, Math.max(0, i));
  emit();
  const onTop = gone.some((l) => l.id === stateLayer());
  const steps = gone.filter((l) => l.entry !== null).length;
  if (onTop && steps) { skip += 1; history.go(-steps); }
  [...gone].reverse().forEach((l) => l.close());
}

/** Esc: close the innermost detail. Returns false when there is none. */
export function closeTopLayer() {
  if (!layers.length) return false;
  closeLayersFrom(layers.length - 1);
  return true;
}

export function useLayers() {
  return useSyncExternalStore((f) => { subs.add(f); return () => { subs.delete(f); }; }, () => snapshot);
}

/** Register a detail view while `open` is true. `label` is its breadcrumb; `close` must make `open` false. */
export function useBackLayer(open: boolean, label: string, close: () => void) {
  const closeRef = useRef(close);
  closeRef.current = close;
  const idRef = useRef<number | null>(null);
  useEffect(() => {
    if (!open) return;
    const id = openLayer(label, () => closeRef.current());
    idRef.current = id;
    return () => { idRef.current = null; releaseLayer(id); };
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (idRef.current !== null) relabel(idRef.current, label); }, [label]);
}

/** The Back link at the top of a detail view: "‹ All processes". */
export function BackButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button type="button" className="backbtn" onClick={onClick} title="Back (Esc, Alt+Left or the mouse Back button)">
      <Icon name="back" size={16} /><span>{label}</span>
    </button>
  );
}
