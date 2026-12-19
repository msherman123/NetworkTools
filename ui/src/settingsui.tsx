import { ReactNode, useRef, useState } from "react";
import { Icon } from "./icons";
import { THEMES } from "./theme";

/**
 * Building blocks for Settings in the Windows 11 pattern: rows grouped under a small heading,
 * an icon and two lines of text on the left, the control on the right. A row with `children`
 * is an expander: the control stays on the right and the details fold out underneath.
 */
export function SettingGroup({ title, children, id }: { title?: string; children: ReactNode; id?: string }) {
  return (
    <section className="sgroup" id={id} aria-label={title}>
      {title && <h3 className="sgroup-title">{title}</h3>}
      <div className="sgroup-rows">{children}</div>
    </section>
  );
}

export function SettingRow({ icon, title, desc, control, children, defaultOpen = false, storeKey, onContextMenu, hidden }: {
  icon?: string; title: ReactNode; desc?: ReactNode; control?: ReactNode; children?: ReactNode; defaultOpen?: boolean; storeKey?: string;
  onContextMenu?: (e: React.MouseEvent) => void; hidden?: boolean;
}) {
  const [open, setOpen] = useState<boolean>(() => {
    const s = storeKey ? localStorage.getItem(`nt-fold-set-${storeKey}`) : null;
    return s === null ? defaultOpen : s === "1";
  });
  const id = useRef(`srow-${Math.random().toString(36).slice(2, 9)}`).current;
  if (hidden) return null;
  const toggle = () => { const n = !open; setOpen(n); if (storeKey) localStorage.setItem(`nt-fold-set-${storeKey}`, n ? "1" : "0"); };
  const head = (
    <>
      {icon && <span className="srow-icon" aria-hidden="true"><Icon name={icon} size={20} /></span>}
      <span className="srow-text"><b>{title}</b>{desc && <small>{desc}</small>}</span>
    </>
  );
  if (!children) {
    return <div className="srow" onContextMenu={onContextMenu}>{head}{control && <span className="srow-ctl">{control}</span>}</div>;
  }
  return (
    <div className={`srow-x ${open ? "open" : ""}`} onContextMenu={onContextMenu}>
      <div className="srow">
        <button type="button" className="srow-hit" aria-expanded={open} aria-controls={id} onClick={toggle}>{head}</button>
        {control && <span className="srow-ctl">{control}</span>}
        <button type="button" className="iconbtn srow-chev" aria-label={open ? "Hide details" : "Show details"} aria-expanded={open} aria-controls={id} onClick={toggle}>
          <span className={`chev ${open ? "open" : ""}`}><Icon name="chev" size={16} /></span>
        </button>
      </div>
      {open && <div className="srow-body" id={id}>{children}</div>}
    </div>
  );
}

/** A Windows-style on/off switch with its state written beside it. */
export function Toggle({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <label className="toggle">
      <span className="toggle-state">{on ? "On" : "Off"}</span>
      <input type="checkbox" role="switch" checked={on} aria-label={label} onChange={(e) => onChange(e.target.checked)} />
      <span className="toggle-track" aria-hidden="true"><span className="toggle-knob" /></span>
    </label>
  );
}

/** Theme preview cards (a miniature of the app in that theme). Shared by Settings and the welcome. */
export function ThemeCards({ dark, active, onPick, small }: { dark: boolean; active: string; onPick: (id: string) => void; small?: boolean }) {
  return (
    <div className={`themes ${small ? "sm" : ""}`} role="radiogroup" aria-label={dark ? "Dark themes" : "Light themes"}>
      {THEMES.filter((t) => t.dark === dark).map((t) => {
        const on = active === t.id;
        const w = t.sw;
        return (
          <button key={t.id} type="button" role="radio" aria-checked={on} className={`theme-card ${on ? "on" : ""}`} onClick={() => onPick(t.id)}>
            <span className="theme-prev" aria-hidden="true" style={{ background: w.bg, borderColor: w.border }}>
              <span style={{ width: "30%", background: w.panel, borderRight: `1px solid ${w.border}`, padding: "12px 8px", display: "flex", flexDirection: "column", gap: 8 }}>
                <i style={{ width: "70%", background: w.accent }} /><i style={{ width: "85%", background: w.surface2 }} /><i style={{ width: "60%", background: w.surface2 }} />
              </span>
              <span style={{ flex: 1, padding: 12, display: "flex", flexDirection: "column", gap: 8 }}>
                <i style={{ width: "50%", height: 8, background: w.text, opacity: 0.85 }} />
                <span style={{ flex: 1, borderRadius: 6, background: w.surface, border: `1px solid ${w.border}` }} />
                <i style={{ width: "40%", height: 14, borderRadius: 4, background: w.btn }} />
              </span>
            </span>
            <span className="row" style={{ gap: 8 }}>
              <span style={{ minWidth: 0 }}><b style={{ display: "block" }}>{t.name}</b>{!small && <small className="muted">{t.sub}</small>}</span>
              {on && <span style={{ marginLeft: "auto", color: "var(--accent)" }}><Icon name="check" size={16} /></span>}
            </span>
          </button>
        );
      })}
    </div>
  );
}
