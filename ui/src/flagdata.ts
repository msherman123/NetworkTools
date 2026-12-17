/// <reference types="vite/client" />
// Every country flag as SVG text, in one chunk that loads the first time a flag is shown.
// Windows does not draw flag emoji (it shows the two letters), so the app carries its own flags.
// Source: country-flag-icons (MIT), 3:2 versions.
const files = import.meta.glob("../node_modules/country-flag-icons/3x2/*.svg", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
const flags: Record<string, string> = {};
for (const [path, svg] of Object.entries(files)) {
  const cc = path.slice(path.lastIndexOf("/") + 1, -4);
  flags[cc] = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}
export default flags;
