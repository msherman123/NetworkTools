import { useEffect, useState } from "react";

/** The four themes. Swatches feed the previews on the Settings page; the real colours live in styles.css. */
export const THEMES = [
  { id: "midnight", name: "Midnight", sub: "Dark · blue", dark: true,
    sw: { bg: "#0B0F14", panel: "#0F141A", surface: "#141A22", surface2: "#19212B", border: "#1F2832", text: "#E6EBF0", accent: "#5B9BFF", btn: "#2F6FE4" } },
  { id: "graphite", name: "Graphite", sub: "Dark · neutral, teal", dark: true,
    sw: { bg: "#111214", panel: "#16171A", surface: "#1B1C20", surface2: "#24252A", border: "#2C2E33", text: "#ECECEE", accent: "#2DD4BF", btn: "#0F766E" } },
  { id: "daylight", name: "Daylight", sub: "Light · cool, blue", dark: false,
    sw: { bg: "#F6F7F9", panel: "#FFFFFF", surface: "#FFFFFF", surface2: "#F2F4F7", border: "#E4E7EC", text: "#101828", accent: "#1F63D6", btn: "#1F63D6" } },
  { id: "stone", name: "Stone", sub: "Light · warm, teal", dark: false,
    sw: { bg: "#F7F6F3", panel: "#FFFFFF", surface: "#FFFFFF", surface2: "#F0EEE9", border: "#E5E2DB", text: "#1C1917", accent: "#0F766E", btn: "#0F766E" } },
] as const;

export interface ThemePrefs { theme: string; followSystem: boolean; darkTheme: string; lightTheme: string; density: "comfortable" | "compact" }

const DEFAULTS: ThemePrefs = { theme: "midnight", followSystem: false, darkTheme: "midnight", lightTheme: "daylight", density: "comfortable" };

function loadPrefs(): ThemePrefs {
  let p: Partial<ThemePrefs> = {};
  try { p = JSON.parse(localStorage.getItem("nt-appearance") || "{}"); } catch { /* none saved */ }
  // Carry over the old dark or light choice from earlier versions
  const old = localStorage.getItem("nt-theme");
  if (!p.theme && old) p.theme = old === "light" ? "daylight" : "midnight";
  const ok = (id: any, fb: string) => (THEMES.some((t) => t.id === id) ? id : fb);
  return { ...DEFAULTS, ...p, theme: ok(p.theme, DEFAULTS.theme), darkTheme: ok(p.darkTheme, DEFAULTS.darkTheme), lightTheme: ok(p.lightTheme, DEFAULTS.lightTheme) };
}

const query = typeof matchMedia !== "undefined" ? matchMedia("(prefers-color-scheme: dark)") : null;

/** Theme preferences, and the theme in effect right now (follows Windows dark and light mode when asked to). */
export function useAppearance() {
  const [prefs, setPrefs] = useState<ThemePrefs>(loadPrefs);
  const [systemDark, setSystemDark] = useState(() => query?.matches ?? true);
  useEffect(() => {
    if (!query) return;
    const f = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    query.addEventListener("change", f);
    return () => query.removeEventListener("change", f);
  }, []);
  const active = prefs.followSystem ? (systemDark ? prefs.darkTheme : prefs.lightTheme) : prefs.theme;
  useEffect(() => {
    document.documentElement.dataset.theme = active;
    document.documentElement.dataset.density = prefs.density;
    localStorage.setItem("nt-appearance", JSON.stringify(prefs));
  }, [active, prefs]);
  const update = (p: Partial<ThemePrefs>) => setPrefs((cur) => ({ ...cur, ...p }));
  return { prefs, update, active, systemDark };
}
