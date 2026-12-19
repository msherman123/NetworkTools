import { Fragment, ReactNode, useEffect, useState } from "react";
import { api, post } from "./api";
import { useApp } from "./App";
import { DataGrid, RowMenu } from "./grid";
import { Icon } from "./icons";
import { BackupsDialog, ConfirmDialog } from "./manage";
import { MenuEntry, MenuSpec } from "./menu";
import { Btn, Chip, Collapsible, FilterChip, Tone } from "./ui";

// Result views for the Firewall rules review and the Certificate store audit, with their fix actions.
// A flagged row gets a visible "Fix" button (a menu of its actions); right-click on the row opens the same items.
// Every action goes through a confirm dialog that shows the exact command, and the engine saves a backup first
// (Backups and undo). Native Windows app: the Fix items map 1:1 to a row's context menu.

export interface FixAction { id: string; label: string; detail: string; command: string; danger?: boolean }

const STATUS_TONE: Record<string, Tone> = { Problem: "bad", Check: "warn", OK: "ok" };
const ICON: Record<string, string> = { disable: "stop", restrict: "lan", delete: "trash", move: "lock", remove: "trash" };

function StatusChip({ s }: { s: string }) {
  return <Chip sm tone={STATUS_TONE[s] || "neutral"}>{s}</Chip>;
}

/** Shown above the results when NetworkTools isn't elevated: says why fixes are greyed out and offers the restart. */
export function AdminBanner({ admin, what, partly }: { admin: boolean; what: string; partly?: string }) {
  const { toast } = useApp();
  const [ask, setAsk] = useState(false);
  if (admin) return null;
  return (
    <div className="banner warn">
      <Icon name="lock" size={16} />
      <span className="grow">
        <b>Fixes need administrator rights.</b> NetworkTools isn't running as administrator, so {what} {partly ? `are greyed out (${partly})` : "are greyed out"}.
        The review itself works either way.
      </span>
      <Btn sm icon="shield" onClick={() => setAsk(true)}>Restart as administrator</Btn>
      {ask && (
        <ConfirmDialog title="Restart as administrator?" confirm="Restart" danger={false} onClose={() => setAsk(false)}
          onConfirm={async () => { const r = await post<any>("/api/restart-admin", {}); toast(r.message); }}>
          <span className="muted">Windows will ask for permission. NetworkTools then opens again in a new browser tab with full rights; run the review again there.</span>
        </ConfirmDialog>)}
    </div>
  );
}

/** Confirm step before every change: what happens, the exact command, and what is saved first. */
function FixConfirm({ target, action, saved, extra, onConfirm, onClose }: {
  target: string; action: FixAction; saved: string; extra?: ReactNode; onConfirm: () => Promise<any>; onClose: () => void;
}) {
  return (
    <ConfirmDialog title={`${action.label}?`} confirm={action.label} danger={!!action.danger} onClose={onClose} onConfirm={onConfirm}>
      <p style={{ marginTop: 0 }}><b>{target}</b></p>
      <p>{action.detail}</p>
      {extra}
      <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Runs:</div>
      <pre className="mono" style={{ margin: "4px 0 12px", padding: 8, borderRadius: 8, background: "var(--surface2)", whiteSpace: "pre-wrap", wordBreak: "break-all", fontSize: "var(--fs-caption)" }}>{action.command}</pre>
      <p className="muted" style={{ fontSize: "var(--fs-caption)", marginBottom: 0 }}>
        <Icon name="history" size={12} /> {saved} Undo it any time in Backups and undo. The change is written to the change log.</p>
    </ConfirmDialog>
  );
}

/** What NetworkTools changed from this tool, newest first, with the way to undo. */
function ChangeLog({ tool, stamp }: { tool: string; stamp: number }) {
  const [list, setList] = useState<any[]>([]);
  const [backups, setBackups] = useState(false);
  useEffect(() => { api<any[]>(`/api/audit/changes?tool=${tool}`).then(setList).catch(() => setList([])); }, [tool, stamp]);
  const WORD: Record<string, string> = { disable: "Disabled", restrict: "Restricted", delete: "Deleted", move: "Moved to Untrusted", remove: "Removed", undo: "Undone" };
  return (
    <Collapsible title="Changes made here" storeKey={`nt-fixlog-${tool}`} icon="history" badge={list.length ? <Chip sm>{list.length}</Chip> : undefined}
      hint="Every fix and undo from this tool, newest first"
      actions={<Btn sm icon="history" onClick={() => setBackups(true)}>Backups and undo</Btn>}>
      {list.length === 0 ? <div className="muted">Nothing changed yet.</div> : (
        <table className="t"><tbody>
          {list.map((c, i) => (
            <tr key={i}>
              <td className="dim" style={{ whiteSpace: "nowrap" }}>{String(c.at || "").replace("T", " ").slice(0, 19)}</td>
              <td>{c.ok ? <Chip sm tone={c.action === "undo" ? "neutral" : "ok"}>{WORD[c.action] || c.action}</Chip> : <Chip sm tone="bad">Failed</Chip>}</td>
              <td><b>{c.target}</b>{c.error && <div className="dim" style={{ fontSize: "var(--fs-caption)" }}>{c.error}</div>}</td>
              <td className="mono dim" style={{ fontSize: "var(--fs-caption)", wordBreak: "break-all" }}>{c.command}</td>
            </tr>))}
        </tbody></table>)}
      {backups && <BackupsDialog onClose={() => setBackups(false)} />}
    </Collapsible>
  );
}

/** Field list for a row's detail panel. */
function Fields({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <div style={{ display: "grid", gridTemplateColumns: "max-content 1fr", gap: "4px 16px", fontSize: "var(--fs-caption)" }}>
      {rows.filter(([, v]) => v !== "" && v !== null && v !== undefined).map(([k, v]) => (
        <Fragment key={k}><span className="muted">{k}</span><span style={{ wordBreak: "break-all" }}>{v}</span></Fragment>))}
    </div>
  );
}

/** Buttons for a row's actions (detail panel), plus the same items as menu entries (Fix button, right-click). */
function fixItems(actions: FixAction[], allowed: boolean, why: string, pick: (a: FixAction) => void): MenuEntry[] {
  return actions.map((a) => ({ icon: ICON[a.id], label: `${a.label}…`, danger: a.danger, disabled: !allowed, title: allowed ? a.detail : why, onClick: () => pick(a) }));
}

function ActionButtons({ actions, allowed, why, pick }: { actions: FixAction[]; allowed: boolean; why: string; pick: (a: FixAction) => void }) {
  if (!actions.length) return null;
  return (
    <div className="row wrap" style={{ gap: 8, marginTop: 12 }}>
      {actions.map((a) => (
        <Btn key={a.id} sm kind={a.danger ? "danger" : a.id === "restrict" || a.id === "move" ? "primary" : "secondary"} icon={ICON[a.id]}
          disabled={!allowed} title={allowed ? a.detail : why} onClick={() => pick(a)}>{a.label}</Btn>))}
      {!allowed && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}><Icon name="lock" size={12} /> {why}</span>}
    </div>
  );
}

const DONE: Record<string, string> = { disable: "Disabled", restrict: "Local network only", delete: "Deleted", move: "Untrusted", remove: "Removed" };

// ---- Firewall rules review -------------------------------------------------------------------------------------
export function FirewallRulesView({ d }: { d: { profiles: any[]; rules: any[]; admin: boolean; total: number } }) {
  const { toast } = useApp();
  const [done, setDone] = useState<Record<string, string>>({});
  const [onlyFlagged, setOnlyFlagged] = useState(true);
  const [fixing, setFixing] = useState<{ r: any; a: FixAction } | null>(null);
  const [stamp, setStamp] = useState(0);
  const rules = d.rules;
  const bad = rules.filter((r) => r.status === "Problem").length;
  const check = rules.filter((r) => r.status === "Check").length;
  const fixable = rules.filter((r) => r.actions?.length && !done[r.id]).length;
  const profBad = d.profiles.filter((p) => p.status === "Problem");
  const shown = onlyFlagged ? rules.filter((r) => r.status !== "OK") : rules;
  const why = "Start NetworkTools as administrator to change firewall rules";
  const actionsOf = (r: any): FixAction[] => (done[r.id] ? [] : r.actions || []);
  const pick = (r: any) => (a: FixAction) => setFixing({ r, a });
  const menu = (r: any): MenuSpec => ({
    label: r.name, head: r.name, items: [
      ...fixItems(actionsOf(r), d.admin, why, pick(r)),
      r.locked && { icon: "lock", label: "Managed outside this PC", disabled: true, title: r.locked, onClick: () => {} },
      "-",
      { icon: "copy", label: "Copy rule name", onClick: () => { navigator.clipboard.writeText(r.name); toast("Copied"); } },
      r.id && { icon: "copy", label: "Copy rule ID", title: r.id, onClick: () => { navigator.clipboard.writeText(r.id); toast("Copied"); } },
      r.program_path && { icon: "copy", label: "Copy program path", onClick: () => { navigator.clipboard.writeText(r.program_path); toast("Copied"); } },
    ] });
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="statrow">
        <div><b style={{ color: bad ? "var(--bad)" : undefined }}>{bad}</b><small>risky rules</small></div>
        <div><b style={{ color: check ? "var(--warn)" : undefined }}>{check}</b><small>to check</small></div>
        <div><b style={{ color: profBad.length ? "var(--bad)" : undefined }}>{profBad.length ? profBad.map((p) => p.profile).join(", ") : "All on"}</b><small>{profBad.length ? "profile problems" : "firewall profiles"}</small></div>
        <div><b>{fixable}</b><small>can be fixed here</small></div>
      </div>
      <AdminBanner admin={d.admin} what="Disable, Restrict and Delete" />
      <Collapsible title="Firewall profiles" storeKey="nt-fw-profiles" defaultOpen={profBad.length > 0} icon="shield"
        hint={profBad.length ? `${profBad.length} with a problem` : "Domain, Private and Public all block inbound by default"}>
        <table className="t">
          <thead><tr><th style={{ width: 96 }}>Status</th><th>Profile</th><th>Firewall</th><th>Inbound default</th><th>Outbound default</th><th>Meaning</th></tr></thead>
          <tbody>{d.profiles.map((p) => (
            <tr key={p.profile}><td><StatusChip s={p.status} /></td><td><b>{p.profile}</b></td><td>{p.firewall}</td><td>{p.inbound}</td><td>{p.outbound}</td><td className="dim">{p.why}</td></tr>))}
          </tbody>
        </table>
      </Collapsible>
      <DataGrid id="firewall_rules-fix" rows={shown} rowKey={(r: any, i) => r.id || i} noun={["rule", "rules"]} search={shown.length > 12}
        title={onlyFlagged ? `Rules to look at (${shown.length})` : `Inbound rules (${shown.length} of ${d.total})`}
        toolbar={<FilterChip label="Only flagged" icon="filter" on={onlyFlagged} onClick={() => setOnlyFlagged(!onlyFlagged)} />}
        empty={onlyFlagged ? "No rule exposes this PC" : "No inbound rules listed"}
        rowClass={(r: any) => (done[r.id] === "delete" ? "dim" : "")}
        rowMenu={menu}
        cols={[
          { key: "status", label: "Status", width: 96, render: (r: any) => done[r.id] ? <Chip sm tone="ok" icon="check">{DONE[done[r.id]]}</Chip> : <StatusChip s={r.status} /> },
          { key: "name", label: "Rule", render: (r: any) => <span style={{ display: "inline-block", minWidth: 160 }}><b>{r.name}</b>{r.group && <div className="dim" style={{ fontSize: "var(--fs-caption)" }}>{r.group}</div>}</span> },
          { key: "why", label: "Why", render: (r: any) => <span className="dim" style={{ fontSize: "var(--fs-caption)", display: "inline-block", minWidth: 220 }}>{r.why}</span> },
          { key: "ports", label: "Open to", value: (r: any) => `${r.protocol} ${r.ports} ${r.from} ${r.profiles}`, render: (r: any) => (
            <span style={{ whiteSpace: "nowrap" }}><span className="mono">{r.protocol} {r.ports}</span>
              <div className="dim" style={{ fontSize: "var(--fs-caption)" }}>from {done[r.id] === "restrict" ? "LocalSubnet" : r.from} · {r.profiles === "Any" ? "every profile" : r.profiles}</div></span>) },
          { key: "from", label: "From", hidden: true, render: (r: any) => done[r.id] === "restrict" ? "LocalSubnet" : r.from },
          { key: "profiles", label: "Profiles", hidden: true },
          { key: "program", label: "Program", hidden: true },
          { key: "fix", label: "", width: 1, value: () => "", render: (r: any) => actionsOf(r).length
            ? <span onClick={(e) => e.stopPropagation()}><RowMenu label={`Fix ${r.name}`} head={r.name} text="Fix" icon="shield" items={fixItems(actionsOf(r), d.admin, why, pick(r))} /></span>
            : r.locked && r.status !== "OK" ? <span title={r.locked} className="muted"><Icon name="lock" size={16} /></span> : null },
        ]}
        detail={(r: any) => (
          <div style={{ padding: "8px 4px" }}>
            <Fields rows={[["Why", r.why], ["Protocol and ports", `${r.protocol} ${r.ports}`], ["From address", done[r.id] === "restrict" ? "LocalSubnet" : r.from],
              ["Profiles", r.profiles], ["Program", r.program_path || r.program], ["Service", r.service], ["Group", r.group],
              ["Enabled", done[r.id] === "disable" ? "No" : r.enabled], ["Stored", r.source === "Local" ? "On this PC" : r.source], ["Rule ID", <span className="mono">{r.id}</span>]]} />
            {r.locked && <div className="muted" style={{ marginTop: 8, fontSize: "var(--fs-caption)" }}><Icon name="lock" size={12} /> {r.locked}</div>}
            {r.builtin && actionsOf(r).length > 0 && <div className="muted" style={{ marginTop: 8, fontSize: "var(--fs-caption)" }}>A built-in Windows rule: it can be disabled or restricted, not deleted.</div>}
            <ActionButtons actions={actionsOf(r)} allowed={d.admin} why={why} pick={pick(r)} />
          </div>)}
      />
      <ChangeLog tool="firewall_rules" stamp={stamp} />
      {fixing && (
        <FixConfirm target={fixing.r.name} action={fixing.a} onClose={() => setFixing(null)}
          saved="NetworkTools saves this rule's settings and a full export of the firewall policy first."
          extra={fixing.a.id === "restrict" ? <p className="muted" style={{ fontSize: "var(--fs-caption)" }}>Devices on other networks, including the internet and VPN peers outside your subnet, will no longer reach it.</p> : undefined}
          onConfirm={async () => {
            const res = await post<any>("/api/audit/firewall/fix", { id: fixing.r.id, action: fixing.a.id });
            setDone((m) => ({ ...m, [fixing.r.id]: fixing.a.id }));
            setStamp((s) => s + 1);
            toast(res.message, "ok");
          }} />)}
    </div>
  );
}

// ---- Certificate store audit -----------------------------------------------------------------------------------
export function CertAuditView({ d }: { d: { certs: any[]; rest: any[]; admin: boolean; recent_days: number; roots: number; publishers: number } }) {
  const { toast } = useApp();
  const [done, setDone] = useState<Record<string, string>>({});
  const [onlyFlagged, setOnlyFlagged] = useState(true);
  const [fixing, setFixing] = useState<{ r: any; a: FixAction } | null>(null);
  const [stamp, setStamp] = useState(0);
  const key = (r: any) => `${r.store_path}|${r.thumbprint}`;
  const certs = d.certs;
  const bad = certs.filter((r) => r.status === "Problem").length;
  const check = certs.filter((r) => r.status === "Check").length;
  const machineFlagged = certs.some((r) => r.status !== "OK" && r.needs_admin);
  const shown = onlyFlagged ? certs.filter((r) => r.status !== "OK") : certs;
  const why = "Certificates for all users need NetworkTools started as administrator";
  const allowed = (r: any) => d.admin || !r.needs_admin;
  const actionsOf = (r: any): FixAction[] => (done[key(r)] ? [] : r.actions || []);
  const pick = (r: any) => (a: FixAction) => setFixing({ r, a });
  const menu = (r: any): MenuSpec => ({
    label: r.name, head: r.name, items: [
      ...fixItems(actionsOf(r), allowed(r), why, pick(r)),
      "-",
      { icon: "copy", label: "Copy name", onClick: () => { navigator.clipboard.writeText(r.name); toast("Copied"); } },
      { icon: "copy", label: "Copy thumbprint", onClick: () => { navigator.clipboard.writeText(r.thumbprint); toast("Copied"); } },
    ] });
  const cols = [
    { key: "status", label: "Status", width: 96, render: (r: any) => done[key(r)] ? <Chip sm tone="ok" icon="check">{DONE[done[key(r)]]}</Chip> : <StatusChip s={r.status} /> },
    { key: "name", label: "Certificate", render: (r: any) => <span style={{ display: "inline-block", minWidth: 160 }}><b>{r.name}</b><div className="dim" style={{ fontSize: "var(--fs-caption)" }}>{r.store}</div></span> },
    { key: "why", label: "Why", render: (r: any) => <span className="dim" style={{ fontSize: "var(--fs-caption)", display: "inline-block", minWidth: 220 }}>{r.why}</span> },
    { key: "issuer", label: "Issued by", hidden: true },
    { key: "expires", label: "Expires" },
    { key: "thumbprint", label: "Thumbprint", mono: true, hidden: true },
    { key: "fix", label: "", width: 1, value: () => "", render: (r: any) => actionsOf(r).length
      ? <span onClick={(e) => e.stopPropagation()}><RowMenu label={`Fix ${r.name}`} head={r.name} text="Fix" icon="shield" items={fixItems(actionsOf(r), allowed(r), why, pick(r))} /></span> : null },
  ];
  const detail = (r: any) => (
    <div style={{ padding: "8px 4px" }}>
      <Fields rows={[["Why", r.why], ["Store", `${r.store} (${r.store_path})`], ["Issued by", r.issuer], ["Self-signed", r.self_signed ? "Yes" : "No"],
        ["Issued", r.issued], ["Expires", r.expires], ["Trusted for", r.purposes], ["Private key on this PC", r.private_key ? "Yes" : "No"],
        ["Thumbprint", <span className="mono">{r.thumbprint}</span>]]} />
      <ActionButtons actions={actionsOf(r)} allowed={allowed(r)} why={why} pick={pick(r)} />
    </div>);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="statrow">
        <div><b style={{ color: bad ? "var(--bad)" : undefined }}>{bad}</b><small>problems</small></div>
        <div><b style={{ color: check ? "var(--warn)" : undefined }}>{check}</b><small>to check</small></div>
        <div><b>{d.roots}</b><small>trusted roots</small></div>
        <div><b>{d.publishers}</b><small>trusted publishers</small></div>
      </div>
      <AdminBanner admin={d.admin || !machineFlagged} what="Remove and Move to Untrusted" partly="for certificates stored for all users; ones in your own account can be fixed now" />
      <DataGrid id="cert_audit-fix" rows={shown} rowKey={(r: any) => key(r)} noun={["certificate", "certificates"]} search={shown.length > 12}
        title={onlyFlagged ? `Flagged (${shown.length})` : `Trusted roots and publishers (${shown.length})`}
        toolbar={<FilterChip label="Only flagged" icon="filter" on={onlyFlagged} onClick={() => setOnlyFlagged(!onlyFlagged)} />}
        empty={onlyFlagged ? "Every trusted root and publisher looks normal" : "No certificates"}
        rowClass={(r: any) => (done[key(r)] ? "dim" : "")} rowMenu={menu} cols={cols} detail={detail} />
      {d.rest.length > 0 && (
        <Collapsible title={`Intermediates and root program (${d.rest.length})`} storeKey="nt-cert-rest" hint="Listed for reference; no fixes here">
          <DataGrid id="cert_audit-rest" rows={d.rest} rowKey={(r: any) => key(r)} search noun={["certificate", "certificates"]} cols={cols.filter((c) => c.key !== "fix")} />
        </Collapsible>)}
      <ChangeLog tool="cert_audit" stamp={stamp} />
      {fixing && (
        <FixConfirm target={`${fixing.r.name} (${fixing.r.store})`} action={fixing.a} onClose={() => setFixing(null)}
          saved={`NetworkTools exports the certificate first${fixing.r.private_key ? " (with its private key when Windows allows it)" : ""}.`}
          extra={fixing.r.store_path === "CurrentUser\\Root" ? <p className="muted" style={{ fontSize: "var(--fs-caption)" }}>Windows asks you to confirm once more for your own account's root store. Choose Yes in that window.</p> : undefined}
          onConfirm={async () => {
            const res = await post<any>("/api/audit/cert/fix", { store: fixing.r.store_path, thumbprint: fixing.r.thumbprint, action: fixing.a.id, recent_days: d.recent_days });
            setDone((m) => ({ ...m, [key(fixing.r)]: fixing.a.id }));
            setStamp((s) => s + 1);
            toast(res.message, "ok");
          }} />)}
    </div>
  );
}
