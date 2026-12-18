import { startJob } from "./jobs";
import { useEffect, useState } from "react";
import { post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { ThemeCards, Toggle } from "./settingsui";
import { THEMES } from "./theme";
import { Btn, Chip, Segmented, useDialog } from "./ui";

/**
 * First-run welcome: three optional steps (theme, home network, vendor lists), every one skippable.
 * Shown once, only to a fresh install (no NetworkTools keys in this browser yet), so people who already
 * use the app are never interrupted. Settings > General > "Show the welcome again" reopens it.
 */
// decided before the app writes its own keys on first render
const FIRST_RUN = typeof localStorage !== "undefined" && !localStorage.getItem("nt-welcome") && !Object.keys(localStorage).some((k) => k.startsWith("nt-"));
const OPEN_EVENT = "nt-welcome-open";
export const openWelcome = () => dispatchEvent(new Event(OPEN_EVENT));

const STEPS = [
  { id: "theme", title: "Choose a theme", sub: "You can change it any time in Settings > Appearance." },
  { id: "network", title: "Pick your home network", sub: "Discovery and Overview use it as their default target." },
  { id: "vendors", title: "Name the makers of devices", sub: "Free lists that turn MAC addresses and Bluetooth IDs into company names." },
];

export function Welcome() {
  const [open, setOpen] = useState(FIRST_RUN);
  useEffect(() => { const f = () => setOpen(true); addEventListener(OPEN_EVENT, f); return () => removeEventListener(OPEN_EVENT, f); }, []);
  if (!open) return null;
  return <WelcomeDialog onClose={() => { localStorage.setItem("nt-welcome", "done"); setOpen(false); }} />;
}

function WelcomeDialog({ onClose }: { onClose: () => void }) {
  const { appearance, status, network, toast, runTool } = useApp();
  const { prefs, update, active } = appearance;
  const [step, setStep] = useState(0);
  const [group, setGroup] = useState<"dark" | "light">(() => (THEMES.find((t) => t.id === active)?.dark === false ? "light" : "dark"));
  const nets: { subnet: string; name: string; ip: string }[] = (status?.interfaces || []).filter((i: any) => i.subnet && !String(i.ip).startsWith("127."));
  const [pick, setPick] = useState<string>("");
  const [label, setLabel] = useState("Home");
  const [discover, setDiscover] = useState(true);
  const [vendorJob, setVendorJob] = useState(false);
  const ref = useDialog(onClose);
  const chosen = pick || nets[0]?.subnet || "";
  const s = STEPS[step];

  const pickTheme = (id: string) => update(prefs.followSystem ? (group === "dark" ? { darkTheme: id } : { lightTheme: id }) : { theme: id });
  const saveNetwork = async () => {
    if (!chosen) return;
    try {
      if (!network.options.some((o) => o.value === chosen)) await post("/api/networks", { kind: "subnet", value: chosen, label: label.trim() || "Home" });
      network.set(chosen);
    } catch (e: any) { toast(e.message, "bad"); }
  };
  const getVendors = async () => {
    try { await startJob("mac_vendor", { update: true }); setVendorJob(true); }
    catch (e: any) { toast(e.message, "bad"); }
  };
  const next = async () => {
    if (s.id === "network") await saveNetwork();
    if (step < STEPS.length - 1) { setStep(step + 1); return; }
    if (discover && chosen) runTool("lan_discovery", { network: chosen }, true);
    onClose();
    toast("You're set. Settings has everything you chose here.");
  };

  return (
    <div className="scrim welcome-scrim">
      <div className="dialog welcome" role="dialog" aria-modal="true" aria-labelledby="welcome-title" ref={ref} tabIndex={-1}>
        <div className="welcome-head">
          <span className="brand-mark"><Icon name="brand" size={16} color="var(--btn-text)" /></span>
          <span className="grow"><small className="muted">Welcome to NetworkTools · step {step + 1} of {STEPS.length}</small>
            <h2 id="welcome-title">{s.title}</h2></span>
          <button type="button" className="iconbtn" aria-label="Close and skip setup" title="Skip setup" onClick={onClose}><Icon name="x" size={16} /></button>
        </div>
        <p className="dim" style={{ margin: 0 }}>{s.sub}</p>

        {s.id === "theme" && <div className="col" style={{ gap: 12 }}>
          <div className="row wrap" style={{ justifyContent: "space-between" }}>
            <Segmented value={group} onChange={(v) => setGroup(v as any)} items={[{ value: "dark", label: "Dark" }, { value: "light", label: "Light" }]} />
            <span className="row" style={{ gap: 8 }}><span className="dim">Follow Windows light and dark mode</span>
              <Toggle on={prefs.followSystem} label="Follow Windows light and dark mode" onChange={(v) => update({ followSystem: v })} /></span>
          </div>
          <ThemeCards small dark={group === "dark"} onPick={pickTheme}
            active={prefs.followSystem ? (group === "dark" ? prefs.darkTheme : prefs.lightTheme) : active} />
        </div>}

        {s.id === "network" && <div className="col" style={{ gap: 12 }}>
          {nets.length === 0 ? <div className="banner accent"><span className="grow">No network found yet. You can add one later in Settings &gt; Networks.</span></div> :
            <div className="col" role="radiogroup" aria-label="Network" style={{ gap: 8 }}>
              {nets.map((n) => (
                <label key={n.subnet + n.ip} className={`welcome-opt ${chosen === n.subnet ? "on" : ""}`}>
                  <input type="radio" name="welcome-net" checked={chosen === n.subnet} onChange={() => setPick(n.subnet)} />
                  <Icon name={/wi-?fi|wlan|wireless/i.test(n.name) ? "wifi" : "lan"} size={20} />
                  <span className="grow"><b className="mono">{n.subnet}</b><small className="muted">{n.name} · this PC is {n.ip}</small></span>
                  {network.options.some((o) => o.value === n.subnet) && <Chip sm tone="ok" icon="check">Saved</Chip>}
                </label>
              ))}
            </div>}
          {nets.length > 0 && <label className="field"><span>Name it</span>
            <input className="input" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Home" /></label>}
        </div>}

        {s.id === "vendors" && <div className="col" style={{ gap: 12 }}>
          <div className="welcome-opt">
            <Icon name="tag" size={20} />
            <span className="grow"><b>Vendor lists</b><small className="muted">From the IEEE and Bluetooth SIG. Downloaded once, then used offline.</small></span>
            {status?.oui && status?.bt_names ? <Chip tone="ok" icon="check">Already downloaded</Chip>
              : vendorJob ? <Chip tone="info" icon="download">Downloading in the background</Chip>
              : <Btn sm kind="primary" icon="download" onClick={getVendors}>Download</Btn>}
          </div>
          {chosen && <label className="welcome-opt">
            <input type="checkbox" checked={discover} onChange={(e) => setDiscover(e.target.checked)} />
            <Icon name="discover" size={20} />
            <span className="grow"><b>Run a first discovery on <span className="mono">{chosen}</span></b><small className="muted">Starts when you press Finish. Results appear on Overview and Devices.</small></span>
          </label>}
        </div>}

        <div className="welcome-foot">
          <span className="welcome-dots" aria-hidden="true">{STEPS.map((x, i) => <i key={x.id} className={i === step ? "on" : i < step ? "done" : ""} />)}</span>
          <button type="button" className="linkbtn" onClick={onClose}>Skip setup</button>
          <span className="grow" />
          {step > 0 && <Btn onClick={() => setStep(step - 1)}>Back</Btn>}
          <Btn kind="primary" onClick={next}>{step === STEPS.length - 1 ? "Finish" : "Next"}</Btn>
        </div>
      </div>
    </div>
  );
}
