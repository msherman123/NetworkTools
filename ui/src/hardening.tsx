import { useState } from "react";
import { post } from "./api";
import { useApp } from "./App";
import { Icon } from "./icons";
import { BackupsDialog, ConfirmDialog } from "./manage";
import { Btn, Chip, FilterChip, Tone } from "./ui";

// Hardening check results: one row per Windows setting, worst first, each with a Fix that the engine backs up first.

const TONE: Record<string, Tone> = { ok: "ok", warn: "warn", bad: "bad", info: "neutral" };
const WORD: Record<string, string> = { ok: "OK", warn: "Check", bad: "Problem", info: "Info" };
const RANK: Record<string, number> = { bad: 0, warn: 1, info: 2, ok: 3 };

export function HardeningView({ d }: { d: { rows: any[]; admin: boolean } }) {
  const { toast } = useApp();
  const [rows, setRows] = useState<any[]>(d.rows);
  const [fixing, setFixing] = useState<any | null>(null);
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [backups, setBackups] = useState(false);
  const count = (s: string) => rows.filter((r) => r.status === s).length;
  const shown = [...rows].sort((a, b) => RANK[a.status] - RANK[b.status]).filter((r) => !onlyIssues || r.status === "bad" || r.status === "warn");
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="statrow">
        <div><b style={{ color: count("bad") ? "var(--bad)" : undefined }}>{count("bad")}</b><small>problems</small></div>
        <div><b style={{ color: count("warn") ? "var(--warn)" : undefined }}>{count("warn")}</b><small>to check</small></div>
        <div><b>{count("ok")}</b><small>look good</small></div>
        <div><b>{rows.filter((r) => r.fix).length}</b><small>can be fixed here</small></div>
      </div>
      <div className="row wrap" style={{ gap: 8 }}>
        <FilterChip label="Only problems" icon="filter" on={onlyIssues} onClick={() => setOnlyIssues(!onlyIssues)} />
        <span style={{ marginLeft: "auto" }} className="row" >
          {!d.admin && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}><Icon name="lock" size={13} /> Fixes need NetworkTools started as administrator</span>}
          <Btn sm icon="history" onClick={() => setBackups(true)}>Backups and undo</Btn>
        </span>
      </div>
      <div className="tablebox"><div className="scroll">
        <table className="t">
          <thead><tr><th style={{ width: 96 }}>Status</th><th>Setting</th><th>Now</th><th>Why it matters</th><th style={{ width: 1 }} /></tr></thead>
          <tbody>
            {shown.map((r) => (
              <tr key={r.id}>
                <td><Chip sm tone={TONE[r.status]}>{WORD[r.status] || r.status}</Chip></td>
                <td><b>{r.title}</b></td>
                <td>{r.current}</td>
                <td className="dim" style={{ fontSize: "var(--fs-caption)", maxWidth: 420 }}>{r.detail}</td>
                <td style={{ whiteSpace: "nowrap" }}>
                  {r.done ? <Chip sm tone="ok" icon="check">Fixed</Chip>
                    : r.fix ? <Btn sm kind="primary" icon="shield" disabled={!d.admin} title={d.admin ? r.fix : "Start NetworkTools as administrator to fix this"}
                      onClick={() => setFixing(r)}>Fix</Btn> : null}
                </td>
              </tr>))}
          </tbody>
        </table>
      </div></div>
      {fixing && (
        <ConfirmDialog title={fixing.fix} confirm="Fix it" danger={false} onClose={() => setFixing(null)}
          onConfirm={async () => {
            const res = await post<any>("/api/hardening/fix", { id: fixing.id });
            setRows((rs) => rs.map((x) => (x.id === fixing.id ? { ...(res.row || x), done: res.row?.status === "ok" || !res.row?.fix } : x)));
            toast(res.message);
          }}>
          <p style={{ marginTop: 0 }}>Now: <b>{fixing.current}</b>. {fixing.detail}</p>
          <p className="muted" style={{ fontSize: "var(--fs-caption)", marginBottom: 0 }}>
            NetworkTools saves the current setting first, so you can put it back in Settings &gt; Data &gt; Backups and undo.
            Some changes take effect after you sign out or restart.</p>
        </ConfirmDialog>)}
      {backups && <BackupsDialog onClose={() => setBackups(false)} />}
    </div>
  );
}
