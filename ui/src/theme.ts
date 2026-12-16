import { useEffect, useState } from "react";

/** The themes: six dark, then six light. Swatches feed the previews on the Settings page; the real colours live in styles.css. */
export const THEMES = [
  { id: "midnight", name: "Midnight", sub: "Dark · blue", dark: true,
    sw: { bg: "#0B0F14", panel: "#0F141A", surface: "#141A22", surface2: "#19212B", border: "#1F2832", text: "#E6EBF0", accent: "#5B9BFF", btn: "#2F6FE4" } },
  { id: "graphite", name: "Graphite", sub: "Dark · neutral, teal", dark: true,
    sw: { bg: "#111214", panel: "#16171A", surface: "#1B1C20", surface2: "#24252A", border: "#2C2E33", text: "#ECECEE", accent: "#2DD4BF", btn: "#0F766E" } },
  { id: "slate", name: "Slate", sub: "Dark · slate, sky blue", dark: true,
    sw: { bg: "#0F172A", panel: "#111B2E", surface: "#162036", surface2: "#1C2740", border: "#24314A", text: "#E2E8F0", accent: "#38BDF8", btn: "#0369A1" } },
  { id: "obsidian", name: "Obsidian", sub: "Dark · near-black, indigo", dark: true,
    sw: { bg: "#09090B", panel: "#0E0E11", surface: "#131316", surface2: "#1A1A1F", border: "#232329", text: "#EDEDEF", accent: "#818CF8", btn: "#4F46E5" } },
  { id: "dusk", name: "Dusk", sub: "Dark · plum grey, violet", dark: true,
    sw: { bg: "#121019", panel: "#17141F", surface: "#1C1926", surface2: "#241F30", border: "#2C2738", text: "#ECE9F2", accent: "#A78BFA", btn: "#6D28D9" } },
  { id: "harbor", name: "Harbor", sub: "Dark · deep teal, cyan", dark: true,
    sw: { bg: "#0A1317", panel: "#0E181D", surface: "#121F25", surface2: "#17272E", border: "#1E2F37", text: "#E3EEF1", accent: "#22D3EE", btn: "#0E7490" } },
  { id: "daylight", name: "Daylight", sub: "Light · cool, blue", dark: false,
    sw: { bg: "#F6F7F9", panel: "#FFFFFF", surface: "#FFFFFF", surface2: "#F2F4F7", border: "#E4E7EC", text: "#101828", accent: "#1F63D6", btn: "#1F63D6" } },
  { id: "stone", name: "Stone", sub: "Light · stone grey, forest green", dark: false,
    sw: { bg: "#EFF1EE", panel: "#E7EAE6", surface: "#FFFFFF", surface2: "#EFF2EE", border: "#DADFD9", text: "#161B17", accent: "#2D6A4F", btn: "#2D6A4F" } },
  { id: "frost", name: "Frost", sub: "Light · cool blue-grey, sky blue", dark: false,
    sw: { bg: "#EBF0F6", panel: "#E3E9F1", surface: "#FFFFFF", surface2: "#EEF2F7", border: "#D6DEE8", text: "#0F172A", accent: "#0369A1", btn: "#0369A1" } },
  { id: "iris", name: "Navy", sub: "Light · cool grey, navy blue", dark: false,
    sw: { bg: "#EFF1F6", panel: "#E7EAF2", surface: "#FFFFFF", surface2: "#F0F2F8", border: "#D9DEE9", text: "#0E1630", accent: "#1E3A8A", btn: "#1E3A8A" } },
  { id: "mist", name: "Mist", sub: "Light · neutral grey, slate", dark: false,
    sw: { bg: "#EEEEF0", panel: "#E7E7EA", surface: "#FFFFFF", surface2: "#F1F1F3", border: "#DDDDE1", text: "#18181B", accent: "#334155", btn: "#334155" } },
  { id: "glacier", name: "Glacier", sub: "Light · pale aqua, cyan", dark: false,
    sw: { bg: "#E9F2F4", panel: "#E3EEF0", surface: "#FFFFFF", surface2: "#EBF4F5", border: "#D2E1E5", text: "#0B1F24", accent: "#0E7490", btn: "#0E7490" } },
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
