import { ReactNode } from "react";
import "./results.css";
import { Tone, Tile } from "./ui";

/** The one-line answer a result view leads with: an icon in the result's tone, the verdict in plain words,
 *  and a line of supporting facts. Actions (buttons) go on the right. Shared by Ping, Traceroute, Port
 *  scanner and DNS so every tool's result reads the same way: key facts first, details below. */
export function Verdict({ tone, icon, title, sub, children }: { tone: Tone; icon: string; title: ReactNode; sub?: ReactNode; children?: ReactNode }) {
  return (
    <div className={`verdict ${tone}`} role="status">
      <Tile icon={icon} size={40} tone={tone} />
      <div className="verdict-text">
        <div className="verdict-title">{title}</div>
        {sub && <div className="verdict-sub">{sub}</div>}
      </div>
      {children && <div className="verdict-actions">{children}</div>}
    </div>
  );
}

/** A row of figures under the verdict (sent, lost, average …). */
export function Stats({ items }: { items: { label: ReactNode; value: ReactNode; unit?: string; tone?: Tone; title?: string }[] }) {
  return (
    <div className="rstats">
      {items.map((s, i) => (
        <div key={i} title={s.title}>
          <b className={s.tone && s.tone !== "neutral" ? `tone-${s.tone}` : undefined}>{s.value}{s.unit && <small> {s.unit}</small>}</b>
          <small>{s.label}</small>
        </div>
      ))}
    </div>
  );
}

export const ms = (v: number | null | undefined) => (v === null || v === undefined ? "—" : v < 1 ? "<1 ms" : `${v} ms`);
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** How a round-trip time feels to someone on the network: under 30 ms is quick, over 150 ms is slow. */
export function latencyWord(avg: number | null | undefined): { word: string; tone: Tone } {
  if (avg === null || avg === undefined) return { word: "", tone: "neutral" };
  if (avg < 30) return { word: "fast", tone: "ok" };
  if (avg < 150) return { word: "normal", tone: "ok" };
  return { word: "slow", tone: "warn" };
}
