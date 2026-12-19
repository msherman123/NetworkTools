import { useEffect, useState } from "react";

/** The themes: three dark, then three light. The System pair copies the standard Windows 11 dark and light colours. Swatches feed the previews on the Settings page; the real colours live in styles.css. */
export const THEMES = [
  { id: "midnight", name: "Midnight", sub: "Dark · blue", dark: true,
    sw: { bg: "#0B0F14", panel: "#0F141A", surface: "#141A22", surface2: "#19212B", border: "#1F2832", text: "#E6EBF0", accent: "#5B9BFF", btn: "#2F6FE4" } },
  { id: "slate", name: "Slate", sub: "Dark · slate, sky blue", dark: true,
    sw: { bg: "#0F172A", panel: "#111B2E", surface: "#162036", surface2: "#1C2740", border: "#24314A", text: "#E2E8F0", accent: "#38BDF8", btn: "#0369A1" } },
  { id: "sysdark", name: "System dark", sub: "Dark · standard Windows", dark: true,
    sw: { bg: "#202020", panel: "#1C1C1C", surface: "#2B2B2B", surface2: "#323232", border: "#353535", text: "#FFFFFF", accent: "#60CDFF", btn: "#60CDFF" } },
  { id: "daylight", name: "Daylight", sub: "Light · cool, blue", dark: false,
    sw: { bg: "#F6F7F9", panel: "#FFFFFF", surface: "#FFFFFF", surface2: "#F2F4F7", border: "#E4E7EC", text: "#101828", accent: "#1F63D6", btn: "#1F63D6" } },
  { id: "frost", name: "Frost", sub: "Light · cool blue-grey, sky blue", dark: false,
    sw: { bg: "#EBF0F6", panel: "#E3E9F1", surface: "#FFFFFF", surface2: "#EEF2F7", border: "#D6DEE8", text: "#0F172A", accent: "#0369A1", btn: "#0369A1" } },
  { id: "syslight", name: "System light", sub: "Light · standard Windows", dark: false,
    sw: { bg: "#F3F3F3", panel: "#EEEEEE", surface: "#FFFFFF", surface2: "#F9F9F9", border: "#E5E5E5", text: "#1A1A1A", accent: "#005FB8", btn: "#005FB8" } },
] as const;

export interface ThemePrefs { theme: string; followSystem: boolean; darkTheme: string; lightTheme: string; density: "comfortable" | "compact" }

const DEFAULTS: ThemePrefs = { theme: "midnight", followSystem: false, darkTheme: "midnight", lightTheme: "daylight", density: "comfortable" };

function loadPrefs(): ThemePrefs {
  let p: Partial<ThemePrefs> = {};
  try { p = JSON.parse(localStorage.getItem("nt-appearance") || "{}"); } catch { /* none saved */ }
  // Carry over the old dark or light choice from earlier versions
  const old = localStorage.getItem("nt-theme");
  if (!p.theme && old) p.theme = old === "light" ? "daylight" : "midnight";
  // Themes removed in 0.8 fall back to the nearest kept one of the same kind
  const RETIRED: Record<string, string> = { graphite: "midnight", obsidian: "midnight", dusk: "midnight", harbor: "slate", stone: "daylight", iris: "daylight", mist: "daylight", glacier: "frost" };
  const ok = (id: any, fb: string) => (THEMES.some((t) => t.id === id) ? id : RETIRED[id] || fb);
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
