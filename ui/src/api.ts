// Talks to the local engine. The engine puts a per-session token in the page; every API call sends it.
const token = document.querySelector<HTMLMetaElement>('meta[name="nt-token"]')?.content ?? "";
// True inside the NetworkTools desktop app (its own window and tray), false in a browser tab
export const inDesktop = document.querySelector<HTMLMetaElement>('meta[name="nt-desktop"]')?.content === "1";
// What happens on "Restart as administrator", in the words that fit where the app runs
export const restartAdminNote = (after = "running tools in this tab stop.") => inDesktop
  ? `Windows will ask for permission. NetworkTools then closes and opens again with full rights; ${after.replace("in this tab ", "").replace(" there", " in the new window")}`
  : `Windows will ask for permission. NetworkTools then opens again in a new browser tab with full rights; ${after}`;

export class ApiError extends Error {}

export async function api<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", "X-NT-Token": token, ...(init.headers || {}) },
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch { /* not JSON */ }
    throw new ApiError(detail);
  }
  return res.json();
}

export const post = <T = any>(path: string, body: unknown) => api<T>(path, { method: "POST", body: JSON.stringify(body) });
export const patch = <T = any>(path: string, body: unknown) => api<T>(path, { method: "PATCH", body: JSON.stringify(body) });
export const put = <T = any>(path: string, body: unknown) => api<T>(path, { method: "PUT", body: JSON.stringify(body) });
export const del = <T = any>(path: string) => api<T>(path, { method: "DELETE" });

export function wsUrl(path: string): string {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  return `${proto}://${location.host}${path}?token=${encodeURIComponent(token)}`;
}

type Listener = (msg: any) => void;
const listeners = new Set<Listener>();
let socket: WebSocket | null = null;

function connect() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  socket = new WebSocket(`${proto}://${location.host}/api/ws?token=${encodeURIComponent(token)}`);
  socket.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    listeners.forEach((l) => l(msg));
  };
  // the UI re-reads its tool list and counts whenever the engine connection (re)opens
  socket.onopen = () => listeners.forEach((l) => l({ type: "hello" }));
  socket.onclose = () => setTimeout(connect, 1500);
}

export function onEvent(l: Listener): () => void {
  if (!socket) connect();
  listeners.add(l);
  return () => listeners.delete(l);
}

export interface Device {
  id: number; key: string; name: string | null; kind: string | null; vendor: string | null; ip: string | null;
  mac: string | null; hostname: string | null; bt_address: string | null; bssid: string | null; mediums: string[];
  rssi: number | null; extra: Record<string, any>; owned: boolean; notes: string; first_seen: number; last_seen: number; is_new?: boolean;
}

export interface ToolField { name: string; label: string; type: string; default: any; options: { value: string; label: string }[];
  help: string; required: boolean; placeholder: string; show_if?: Record<string, any[]> | null; options_from?: string }
export interface Tool { id: string; name: string; category: string; description: string; tagline?: string; icon: string; fields: ToolField[];
  admin_note: string; ready: boolean; status: string; stoppable?: boolean; view?: string; raw_open?: boolean; panel?: string; panel_only?: boolean; note?: string; run_label?: string;
  section: string; tab: string; order: number; subgroup: string; basic: string[] | null; nav: boolean; addon?: string | null;
  needs?: { id: string; required: boolean }[]; needs_any_one?: boolean }
export interface JobEvent { id: number; job_id: string; ts: number; kind: string; data: any }
export interface Job { id: string; tool: string; params: any; status: string; started: number; finished: number | null;
  command: string; summary: string; error: string; events?: JobEvent[]; running?: boolean }

/** Keep only the newest run of each identical (tool + params) job. Input is newest-first. */
export function dedupeJobs(jobs: Job[]): Job[] {
  const seen = new Set<string>();
  const out: Job[] = [];
  for (const j of jobs) {
    const key = j.tool + "\u0000" + JSON.stringify(j.params);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(j);
  }
  return out;
}

export function ago(ts: number | null | undefined): string {
  if (!ts) return "—";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "now";
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h`;
  return new Date(ts * 1000).toLocaleDateString();
}

export function clock(ts: number | null | undefined): string {
  return ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) : "—";
}
