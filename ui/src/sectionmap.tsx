import { useEffect } from "react";
import { Device } from "./api";
import { Icon } from "./icons";
import { ctxMenu, MenuSpec } from "./menu";
import { categorize, Category, catOf, ipNum, MapPrefs, nodeIcon } from "./netmap";
import { connectOptions, ConnectOption, openPorts } from "./pages/Devices";
import { Chip, deviceName, realName } from "./ui";
import { RunButton, useRunning } from "./jobs";

/* ---------------------------------------------------------------------------------------------
 * Section map: one device type opened up from the main map (click an island, a section label or
 * "+N more"). The gateway sits on top, a backbone runs under it and every device in the section
 * hangs off it as a card with its address, maker, open ports and connect buttons.
 * Back: the "All sections" button, Esc, or right-click > Back to the network map.
 * ------------------------------------------------------------------------------------------- */

export function SectionMap({ cat, devices, gateway, prefs, selected, onSelect, onOpen, onBack, deviceMenu, onConnectOpt, onIdentify }: {
  cat: Category; devices: Device[]; gateway: Device | null; prefs: MapPrefs; selected: number | null;
  onSelect: (id: number | null) => void; onOpen: (d: Device) => void; onBack: () => void; deviceMenu: (d: Device) => MenuSpec;
  onConnectOpt: (d: Device, o: ConnectOption) => void; onIdentify?: (ds: Device[]) => Promise<any> | void;
}) {
  const c = catOf(cat);
  const pass = (d: Device) => prefs.filter === "all" || (prefs.filter === "mine" && d.owned) || (prefs.filter === "new" && !!d.is_new) || (prefs.filter === "unlabelled" && !d.owned);
  const items = devices.filter((d) => d !== gateway && categorize(d) === cat).sort((a, b) => ipNum(a.ip) - ipNum(b.ip));
  useEffect(() => {
    const f = (e: KeyboardEvent) => { if (e.key === "Escape" && selected == null && !(e.target as HTMLElement)?.closest?.("input,textarea")) onBack(); };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  }, [onBack, selected]);
  const noPorts = items.filter((d) => openPorts(d).length === 0);
  const identifying = useRunning("identify_devices");

  return (
    <div className="smap" onContextMenu={(e) => { if (!(e.target as HTMLElement).closest(".sm-card")) e.preventDefault(); }}>
      <div className="sm-head">
        <button type="button" className="btn sm ghost" onClick={onBack} title="Back to the network map (Esc)"><Icon name="back" size={14} />All sections</button>
        <span className="sm-crumb-sep">/</span>
        <span className="sm-title"><span className="nm-swatch" style={{ background: c.color, borderRadius: "50%" }} />{c.label}<b>{items.length}</b></span>
        <span className="grow" />
        {onIdentify && (cat === "other" || noPorts.length > 0) && items.length > 0 && (
          <RunButton sm kind="secondary" icon="discover" live={identifying} busy="Identifying" name="Identify devices"
            run={() => onIdentify(cat === "other" ? items : noPorts)}
            title="Checks a few telling ports and looks up names, then sorts each device by type"
            label={cat === "other" ? `Identify these ${items.length}` : `Check ports on ${noPorts.length}`} />
        )}
      </div>

      <div className="sm-root">
        <div className="sm-hub">
          <span className="nm-dot sm-hub-dot"><Icon name="router" size={20} /></span>
          <span><b>{gateway ? realName(gateway) || "Gateway" : "This network"}</b>{gateway?.ip && <span className="mono muted"> {gateway.ip}</span>}</span>
        </div>
      </div>

      {items.length === 0 ? <div className="muted sm-empty">No devices of this type on this network.</div> : (
        <div className="sm-grid" style={{ ["--sm-color" as any]: c.color }}>
          {items.map((d) => {
            const named = realName(d);
            const ports = openPorts(d);
            const opts = connectOptions(d);
            const why = d.extra?.guess?.why as string | undefined;
            return (
              <div key={d.id} role="button" tabIndex={0} className={`sm-card ${selected === d.id ? "sel" : ""} ${pass(d) ? "" : "dim"}`}
                onClick={(e) => { if (!(e.target as HTMLElement).closest("button")) onSelect(selected === d.id ? null : d.id); }}
                onKeyDown={(e) => { if (e.key === "Enter") onSelect(d.id); }}
                onDoubleClick={(e) => { if (!(e.target as HTMLElement).closest("button")) onOpen(d); }}
                {...ctxMenu(() => deviceMenu(d))}>
                <div className="sm-card-top">
                  <span className={`nm-dot sm-dot t-${d.owned ? "ok" : d.is_new ? "warn" : "neutral"}`}><Icon name={nodeIcon(d, cat)} size={16} /></span>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className={`sm-name ellipsis ${named ? "" : "mono"}`} title={deviceName(d)}>{named || d.ip || deviceName(d)}</div>
                    <div className="sm-sub ellipsis">{named && d.ip && <span className="mono">{d.ip}</span>}{named && d.ip && d.vendor ? " · " : ""}{d.vendor || (!named ? "Unknown maker" : "")}</div>
                  </div>
                  {d.is_new && <Chip sm tone="warn">New</Chip>}
                </div>
                {ports.length > 0
                  ? <div className="sm-ports">{ports.slice(0, 8).map((p) => <span key={p.port} className="sm-port" title={p.product || p.service}>{p.port}<i>{p.service}</i></span>)}
                      {ports.length > 8 && <span className="sm-port more">+{ports.length - 8}</span>}</div>
                  : <div className="sm-ports muted">No open ports known yet</div>}
                {why && <div className="sm-why" title="Why it is in this section"><Icon name="info" size={12} />{why}</div>}
                <div className="sm-actions">
                  {opts.slice(0, 3).map((o, i) => (
                    <button key={o.key} type="button" className={`ovb-qc-btn ${i === 0 ? "primary" : ""}`} title={o.title} onClick={() => onConnectOpt(d, o)}>
                      <Icon name={o.icon} size={13} />{o.label}
                    </button>
                  ))}
                  {opts.length === 0 && d.ip && <button type="button" className="ovb-qc-btn" title="Open in Connect" onClick={() => onOpen(d)}><Icon name="connect" size={13} />Connect</button>}
                  {opts.length > 3 && <button type="button" className="ovb-qc-btn" title="More ways to connect" onClick={(e) => { e.stopPropagation(); onSelect(d.id); }}>+{opts.length - 3}</button>}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
