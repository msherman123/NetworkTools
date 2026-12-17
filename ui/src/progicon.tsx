import { useEffect, useState } from "react";
import { post } from "./api";
import { Icon } from "./icons";

/** The icon Windows shows for a program file, read by the engine once per path and kept for the session. */
const icons = new Map<string, string | null>();
const asking = new Set<string>();
const waiting = new Set<() => void>();
let timer: number | undefined;

function fetchSoon() {
  if (timer !== undefined) return;
  timer = window.setTimeout(() => {
    timer = undefined;
    const want = [...asking].filter((p) => !icons.has(p)).slice(0, 200);
    if (!want.length) return;
    post<Record<string, string | null>>("/api/processes/icons", { paths: want })
      .then((r) => want.forEach((p) => icons.set(p, r[p] ?? null)))
      .catch(() => want.forEach((p) => icons.set(p, null)))
      .finally(() => { want.forEach((p) => asking.delete(p)); waiting.forEach((f) => f()); if (asking.size) fetchSoon(); });
  }, 30);
}

/** Ask for many icons at once (a table's worth); components re-render when they arrive. */
export function useProgIcons(paths: (string | null | undefined)[]) {
  const [, bump] = useState(0);
  const key = [...new Set(paths.filter(Boolean) as string[])].sort().join("\n");
  useEffect(() => {
    const f = () => bump((n) => n + 1);
    waiting.add(f);
    return () => { waiting.delete(f); };
  }, []);
  useEffect(() => {
    const want = key ? key.split("\n").filter((p) => !icons.has(p) && !asking.has(p)) : [];
    if (!want.length) return;
    want.forEach((p) => asking.add(p));
    fetchSoon();
  }, [key]);
  return (path?: string | null) => (path ? icons.get(path) : undefined);
}

/** A program's icon, or a plain glyph while it loads or when Windows has none (or hides the path). */
export function ProgIcon({ exe, size = 16, service, box }: { exe?: string | null; size?: number; service?: boolean; box?: number }) {
  const src = useProgIcons([exe])(exe);
  const outer = box || size;
  return (
    <span className="progicon" style={{ width: outer, height: outer }} aria-hidden="true">
      {src ? <img src={src} width={size} height={size} alt="" draggable={false} /> : <Icon name={service ? "settings" : "cpu"} size={Math.min(size, 20)} />}
    </span>
  );
}
