import { useEffect, useState } from "react";
import { api, del, put } from "./api";

/** Quick connect pins and recent connections, kept by the engine (settings table) and shared by every page. */
export interface QuickLast { host?: string; kind: string; port: number | null; user: string; ts: number }
export interface QuickSlot { host: string; pinned: boolean; last: QuickLast | null }
/** recent: every host connected to, one entry each, newest first (up to 30). slots: what Quick connect shows. */
export interface QuickState { pins: string[]; slots: QuickSlot[]; recent: (QuickLast & { host: string })[]; max: number }

let cur: QuickState = { pins: [], slots: [], recent: [], max: 6 };
const subs = new Set<(s: QuickState) => void>();
export function refreshQuick() {
  return api<QuickState>("/api/quick").then((s) => { cur = s; subs.forEach((f) => f(s)); return s; }).catch(() => cur);
}
export function useQuick(): QuickState {
  const [s, set] = useState(cur);
  useEffect(() => { subs.add(set); refreshQuick(); const f = () => refreshQuick(); window.addEventListener("focus", f);
    return () => { subs.delete(set); window.removeEventListener("focus", f); }; }, []);
  return s;
}
export const isPinned = (host?: string | null) => !!host && cur.pins.includes(host.toLowerCase());
export const pinHost = (host: string) => put(`/api/quick/pins/${encodeURIComponent(host)}`, {}).then(refreshQuick);
export const unpinHost = (host: string) => del(`/api/quick/pins/${encodeURIComponent(host)}`).then(refreshQuick);
export const forgetHost = (host: string) => del(`/api/quick/recent/${encodeURIComponent(host)}`).then(refreshQuick);
