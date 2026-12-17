import { useCallback, useEffect, useState } from "react";
import { api, del, onEvent, post } from "./api";
import { useApp } from "./App";
import { ConfirmDialog } from "./manage";
import { Btn, Chip, Collapsible, Tile } from "./ui";

// Settings > Add-ons > Installed: only add-ons that NetworkTools installed itself (the engine records each install in
// addons.py), each with Uninstall. Software installed some other way is never listed, so it is never offered for removal.
//
// Future native Windows app: each row's actions suit a right-click menu (Uninstall…, Show what Uninstall runs, Remove
// from list, View install output), and a left-click on the row could open the details pane with the steps.

interface Step { label: string; command: string; admin: boolean }
export interface InstalledAddon {
  item: string; name: string; what: string; kind: "winget" | "apt" | "wsl"; method: string; package: string; source: string;
  distro: string; installed_at: number | null; origin: "install" | "history"; present: boolean | null;
  wsl_added: boolean; other_distros: string[]; steps: Step[];
}

const when = (ts: number | null) => ts ? new Date(ts * 1000).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" }) : "";

export function InstalledCard() {
  const { toast, go } = useApp();
  const [items, setItems] = useState<InstalledAddon[] | null>(null);
  const [asking, setAsking] = useState<InstalledAddon | null>(null);
  const [running, setRunning] = useState<Record<string, string>>({}); // item -> job id
  const load = useCallback(() => api<{ items: InstalledAddon[] }>("/api/addons/installed").then((r) => setItems(r.items)).catch(() => setItems([])), []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => onEvent((m) => {
    const j = m.type === "job" ? m.job : null;
    if (!j || !j.status || j.status === "running") return;
    if (j.tool === "install_component") load();
    if (j.tool !== "uninstall_addon") return;
    setRunning((r) => Object.fromEntries(Object.entries(r).filter(([, id]) => id !== j.id)));
    load();
    if (j.status === "done") toast(j.summary || "Uninstalled");
    else if (j.status === "failed") toast(j.error || "Uninstall failed", "bad");
  }), [load, toast]);

  const forget = async (a: InstalledAddon) => {
    try { await del(`/api/addons/installed/${a.item}`); toast(`${a.name} removed from the list. Nothing was uninstalled.`); load(); }
    catch (e: any) { toast(e.message, "bad"); }
  };

  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head wrap"><h2>Installed</h2>
        {items && items.length > 0 && <Chip>{items.length} add-on{items.length === 1 ? "" : "s"}</Chip>}
      </div>
      <p className="dim" style={{ marginTop: 0 }}>Add-ons that NetworkTools installed, each with Uninstall. Programs you installed some other way aren&rsquo;t listed.</p>
      {!items ? <div className="muted">Checking…</div> : items.length === 0
        ? <div className="muted">Nothing yet. Add-ons you install below appear here.</div>
        : <div className="prog-list">
          {items.map((a) => {
            const job = running[a.item];
            return (
              <div key={a.item} className="prog-row">
                <div className="row wrap" style={{ gap: 12, alignItems: "flex-start" }}>
                  <Tile icon={a.present === false ? "alert" : "check"} size={32} tone={a.present === false ? "warn" : "ok"} />
                  <div style={{ flex: "1 1 340px", minWidth: 0 }}>
                    <div className="row wrap" style={{ gap: 8 }}><b>{a.name}</b>
                      {a.present === false && <Chip sm tone="warn" title="It looks like it was removed outside NetworkTools">Not found any more</Chip>}
                      {job && <Chip sm tone="accent">Uninstalling…</Chip>}
                    </div>
                    <div className="dim" style={{ fontSize: "var(--fs-body)" }}>{a.what}</div>
                    <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>
                      Installed {a.installed_at ? when(a.installed_at) : ""} with {a.method}
                      {a.distro && a.kind !== "winget" ? ` · ${a.distro}` : ""}
                      {a.origin === "history" && <span title="Found in Run history: installed before NetworkTools kept this list"> · from Run history</span>}
                    </div>
                  </div>
                  <span className="row wrap" style={{ gap: 8, marginLeft: "auto" }}>
                    {job
                      ? <Btn sm icon="external" onClick={() => go(`jobs/${job}`)}>View output</Btn>
                      : <Btn sm kind="danger" icon="trash" onClick={() => setAsking(a)} title={a.steps.map((s) => s.command).join("\n")}>Uninstall…</Btn>}
                    {a.present === false && !job && <Btn sm icon="x" onClick={() => forget(a)} title="Stop listing it. Nothing is uninstalled.">Remove from list</Btn>}
                  </span>
                </div>
                <Collapsible variant="inline" title="What Uninstall runs" hint={a.kind === "wsl" ? "deletes the distribution's files" : "commands"} storeKey={`installed-${a.item}`}>
                  <ol className="prog-steps">{a.steps.map((s) => <li key={s.label}>{s.label}{s.admin && <Chip sm tone="warn">admin</Chip>}
                    <div className="mono muted" style={{ fontSize: "var(--fs-caption)", wordBreak: "break-all" }}>{s.command}</div></li>)}</ol>
                  {a.kind === "wsl" && (a.wsl_added
                    ? <p className="muted" style={{ fontSize: "var(--fs-caption)", margin: "8px 0 0" }}>Uninstall can also remove WSL itself, because NetworkTools installed it{a.other_distros.length ? `, but not while other distributions use it (${a.other_distros.join(", ")})` : ""}.</p>
                    : <p className="muted" style={{ fontSize: "var(--fs-caption)", margin: "8px 0 0" }}>WSL was already on this PC, so only the distribution is removed.</p>)}
                </Collapsible>
              </div>
            );
          })}
        </div>}
      {asking && <UninstallDialog a={asking} onClose={() => setAsking(null)}
        onStarted={(id) => setRunning((r) => ({ ...r, [asking.item]: id }))} />}
    </section>
  );
}

function UninstallDialog({ a, onClose, onStarted }: { a: InstalledAddon; onClose: () => void; onStarted: (jobId: string) => void }) {
  const [sure, setSure] = useState(false);
  const [removeWsl, setRemoveWsl] = useState(false);
  const [autoremove, setAutoremove] = useState(true);
  const canRemoveWsl = a.kind === "wsl" && a.wsl_added && a.other_distros.length === 0;
  const start = async () => {
    const params: Record<string, any> = { item: a.item };
    if (a.kind === "wsl") Object.assign(params, { confirm_delete: sure, remove_wsl: removeWsl && canRemoveWsl });
    if (a.kind === "apt") params.autoremove = autoremove;
    const r = await post<{ id: string }>("/api/jobs", { tool: "uninstall_addon", params });
    onStarted(r.id);
  };
  const distro = a.distro || "Ubuntu";
  return (
    <ConfirmDialog title={a.kind === "wsl" ? `Unregister ${distro} and delete its files?` : `Uninstall ${a.name}?`}
      confirm={a.kind === "wsl" ? "Unregister and delete" : "Uninstall"} disabled={a.kind === "wsl" && !sure} onConfirm={start} onClose={onClose}>
      <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        {a.kind === "winget" && <span className="muted">
          winget removes {a.name}{a.item === "nmap" || a.item === "wireshark" ? ` and ${a.name}'s own uninstall window opens` : ""}. Tools that use it show how to get it again.
          {a.item === "wireshark" && " Its uninstaller asks about Npcap too: keep Npcap if you use Nmap."}</span>}
        {a.kind === "apt" && <>
          <span className="muted">Removes Ubuntu&rsquo;s smbclient package (which holds rpcclient) inside WSL{a.distro ? ` (${a.distro})` : ""}. Nothing else in the distribution is touched.</span>
          <label className="check"><input type="checkbox" checked={autoremove} onChange={(e) => setAutoremove(e.target.checked)} />Also remove packages that were only needed by smbclient</label>
        </>}
        {a.kind === "wsl" && <>
          <div className="banner bad" role="alert"><span className="grow"><b>This deletes everything inside {distro}:</b> your Linux user, home folder, files
            and installed packages, including the Samba tools. It can&rsquo;t be undone. Copy anything you need out of <span className="mono">\\wsl$\{distro}</span> first.</span></div>
          <label className="check"><input type="checkbox" checked={removeWsl} disabled={!canRemoveWsl} onChange={(e) => setRemoveWsl(e.target.checked)} />
            Also uninstall WSL itself (asks for admin rights)</label>
          {!canRemoveWsl && <small className="muted">{!a.wsl_added ? "WSL was already on this PC, so NetworkTools only removes the distribution."
            : `Other distributions still use WSL (${a.other_distros.join(", ")}), so WSL stays.`}</small>}
          <label className="check"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} />
            I understand {distro} and all its files are deleted</label>
        </>}
      </div>
    </ConfirmDialog>
  );
}
