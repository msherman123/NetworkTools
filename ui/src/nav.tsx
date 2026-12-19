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
interface Layer { id: number; label: string; close: () => void; entry: number | null; opened: number }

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
  const l: Layer = { id: ++seq, label, close, entry: null, opened: Date.now() };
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
  // closing a detail can move the address (#/investigate/1.2.3.4 back to #/investigate): that is the same screen, not a new step
  mode = { kind: "replace", t: Date.now(), ttl: 600 };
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

/* ---------------------------------------------------------------------------------------------
 * Page history: the Back button at the top left of the window.
 *
 * Every screen you open from inside the app (a tool that opens another tool, a device row that opens the
 * Host dossier, a breadcrumb, a search result …) adds a step. Back returns to the step before, even when
 * it was a different tool or page, and it closes an open detail first.
 * Clicking anything in the left pane (or G then a letter) starts the history again from that page.
 * Switching tabs inside a page or a tool section replaces the current step instead of adding one.
 * The list lives in sessionStorage, so a reload keeps it.
 * ------------------------------------------------------------------------------------------- */
export interface Step { hash: string; label: string; at: number }
const PH_KEY = "nt-page-history";
const PH_MAX = 50;
const normHash = (h: string) => (!h || h === "#" || h === "#/" ? "#/overview" : h);
const curHash = () => normHash(location.hash);

let steps: Step[] = [];
let arrivedAt = Date.now();   // when the screen on show was opened
const ARRIVAL_MS = 1500;
let stepsSnap: readonly Step[] = [];
let mode: { kind: "reset" | "replace" | "back"; to?: number; t: number; ttl?: number } | null = null;
const phSubs = new Set<() => void>();
function savePH() {
  if (steps.length > PH_MAX) steps = steps.slice(-PH_MAX);
  stepsSnap = steps.map((s) => ({ ...s }));
  try { sessionStorage.setItem(PH_KEY, JSON.stringify(steps)); } catch { /* storage full or off */ }
  phSubs.forEach((f) => f());
}

function onPageChange() {
  const h = curHash();
  const top = steps[steps.length - 1];
  const m = mode && Date.now() - mode.t < (mode.ttl ?? 1500) ? mode : null;
  mode = null;
  if (top && top.hash === h) return;
  if (m?.kind !== "replace" || !m.ttl) arrivedAt = Date.now();
  const step: Step = { hash: h, label: "", at: idx };
  if (m?.kind === "reset" || !top) steps = [step];
  else if (m?.kind === "replace") steps = [...steps.slice(0, -1), step];
  else if (m?.kind === "back") {
    const to = Math.max(0, Math.min(m.to ?? steps.length - 2, steps.length - 1));
    steps = steps.slice(0, to + 1);
    const last = steps[steps.length - 1];
    if (last.hash === h) steps[steps.length - 1] = { ...last, at: idx }; else steps.push(step);
  } else {
    // the browser's own Back/Forward landed on an older entry: walk the list back to it
    const s = stateIdx();
    const i = steps.map((x) => x.hash).lastIndexOf(h);
    if (s !== null && s < top.at && i >= 0 && i < steps.length - 1) { steps = steps.slice(0, i + 1); steps[i] = { ...steps[i], at: s }; }
    else steps.push(step);
  }
  savePH();
}

let phStarted = false;
/** Call after startBackNavigation(), so the history entry already carries its index when a page change is seen. */
export function startPageHistory() {
  if (phStarted) return;
  phStarted = true;
  try { const s = JSON.parse(sessionStorage.getItem(PH_KEY) || "[]"); if (Array.isArray(s)) steps = s.filter((x) => x && typeof x.hash === "string"); } catch { /* none */ }
  const top = steps[steps.length - 1];
  if (!top || top.hash !== curHash()) steps = [{ hash: curHash(), label: "", at: idx }]; else steps[steps.length - 1] = { ...top, at: idx };
  savePH();
  addEventListener("hashchange", onPageChange);

  // the left pane starts over; tab strips (a page's tabs, a tool section's tabs or menu) replace the current step
  document.addEventListener("click", (e) => {
    if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    const a = (e.target as Element | null)?.closest?.('a[href^="#"]') as HTMLAnchorElement | null;
    if (!a) return;
    if (a.closest(".sidebar")) {
      if (normHash(a.getAttribute("href") || "") === curHash()) { steps = [{ ...steps[steps.length - 1], hash: curHash() }]; savePH(); }
      else startOver();
    } else if (a.closest('[role="tablist"], .secmenu')) mode = { kind: "replace", t: Date.now() };
  }, true);

  // Alt+Left and the mouse Back button go back through the app's own history, not the browser's
  addEventListener("keydown", (e) => {
    if (e.defaultPrevented || !e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || e.key !== "ArrowLeft") return;
    if ((e.target as HTMLElement | null)?.closest?.(".xterm")) return;
    e.preventDefault();
    goBack();
  });
  addEventListener("mouseup", (e) => { if (e.button === 3) { e.preventDefault(); goBack(); } });
}

/** The next page change starts the history again (left pane, G then a letter, its right-click Open). */
export function startOver() { mode = { kind: "reset", t: Date.now() }; }

/** Forget the screens before this one (Back's right-click "Start over from this page"). */
export function startOverHere() { if (steps.length > 1) { steps = steps.slice(-1); savePH(); } }

/** The title of the page on screen, for the Back button's tooltip and its right-click list. */
export function labelStep(label: string) {
  const top = steps[steps.length - 1];
  if (top && top.hash === curHash() && top.label !== label) { steps[steps.length - 1] = { ...top, label }; savePH(); }
}

/** Back: close the open detail, or return to the previous screen. False when there is nowhere to go. */
export function goBack(): boolean {
  if (backClosesDetail()) return closeTopLayer();
  return goBackTo(steps.length - 2);
}

/** A detail you opened on this screen closes first. One that came up with the screen itself (a link that opened
 *  the Host dossier on an address) is part of that screen, so Back skips it and returns to the screen before. */
export function backClosesDetail(): boolean {
  const top = layers[layers.length - 1];
  if (!top) return false;
  return steps.length < 2 || top.opened - arrivedAt > ARRIVAL_MS;
}

/** Jump back to step i (the Back button's right-click list), dropping the steps after it. */
export function goBackTo(i: number): boolean {
  if (i < 0 || i >= steps.length - 1) return false;
  mode = { kind: "back", to: i, t: Date.now() };
  location.hash = steps[i].hash;
  return true;
}

export function usePageHistory() {
  return useSyncExternalStore((f) => { phSubs.add(f); return () => { phSubs.delete(f); }; }, () => stepsSnap);
}
