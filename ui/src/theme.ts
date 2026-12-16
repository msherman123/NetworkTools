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
  { id: "daylight", name: "Daylight", sub: "Light · crisp white, blue", dark: false,
    sw: { bg: "#F6F7F9", panel: "#FFFFFF", surface: "#FFFFFF", surface2: "#F2F4F7", border: "#E4E7EC", text: "#101828", accent: "#1F63D6", btn: "#1F63D6" } },
  { id: "stone", name: "Sage", sub: "Light · soft sage, slate blue", dark: false,
    sw: { bg: "#E7ECE6", panel: "#DCE4DB", surface: "#F8FAF7", surface2: "#EEF2EC", border: "#CDD7CB", text: "#17211A", accent: "#335C81", btn: "#335C81" } },
  { id: "frost", name: "Frost", sub: "Light · cool slate, sky blue", dark: false,
    sw: { bg: "#E6EBF1", panel: "#DCE3EB", surface: "#F8FAFC", surface2: "#EDF1F6", border: "#CBD4DF", text: "#0F172A", accent: "#0369A1", btn: "#0369A1" } },
  { id: "iris", name: "Carbon", sub: "Light · neutral grey, charcoal", dark: false,
    sw: { bg: "#EEEFF1", panel: "#FAFAFB", surface: "#FFFFFF", surface2: "#F4F4F6", border: "#DCDDE1", text: "#111113", accent: "#3A4556", btn: "#24272E" } },
  { id: "mist", name: "Mist", sub: "Light · dim grey, low glare, teal", dark: false,
    sw: { bg: "#DEDFE3", panel: "#D2D3D8", surface: "#ECECEF", surface2: "#E3E4E8", border: "#C6C7CE", text: "#15161A", accent: "#0B5F5B", btn: "#0E6763" } },
  { id: "glacier", name: "Glacier", sub: "Light · aqua, cyan", dark: false,
    sw: { bg: "#E2EEF0", panel: "#F5FAFA", surface: "#FFFFFF", surface2: "#EBF4F5", border: "#C8DDE1", text: "#0B1F24", accent: "#0C6A84", btn: "#0C6A84" } },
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
