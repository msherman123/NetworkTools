import { useEffect, useState } from "react";
import { api, del, post } from "./api";
import { useApp } from "./App";
import { ConfirmDialog } from "./manage";
import { Btn, Chip } from "./ui";

/** Who owns public addresses (network name, ASN, country), fetched once per address and kept for the session. */
const owners = new Map<string, any>();
const asking = new Set<string>();

export const flag = (cc?: string | null) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "");

export function useOwners(ips: (string | null | undefined)[]) {
  const [, bump] = useState(0);
  const key = [...new Set(ips.filter(Boolean) as string[])].sort().join(",");
  useEffect(() => {
    const want = key ? key.split(",").filter((ip) => !owners.has(ip) && !asking.has(ip)).slice(0, 100) : [];
    if (!want.length) return;
    want.forEach((ip) => asking.add(ip));
    post<Record<string, any>>("/api/ipinfo", { ips: want })
      .then((r) => { want.forEach((ip) => owners.set(ip, r[ip] || null)); bump((n) => n + 1); })
      .catch(() => {})
      .finally(() => want.forEach((ip) => asking.delete(ip)));
  }, [key]);
  return (ip?: string | null) => (ip ? owners.get(ip) : undefined);
}

export function ownerText(o: any): string {
  if (!o) return "";
  // plain text for sorting, filtering and CSV (pages draw the flag with <Owner> from flags.tsx)
  return [o.country, o.as_name || (o.asn ? `AS${o.asn}` : "")].filter(Boolean).join(" · ");
}

/** Block or unblock an address or a program in Windows Firewall, with the exact rule shown first. */
export function BlockButton({ kind, target, label, sm }: { kind: "ip" | "program"; target: string; label: string; sm?: boolean }) {
  const [blocks, setBlocks] = useState<any[] | null>(null);
  const [ask, setAsk] = useState<"block" | "unblock" | null>(null);
  const load = () => api<any[]>("/api/firewall/blocks").then(setBlocks).catch(() => setBlocks([]));
  useEffect(() => { load(); }, [target]);
  const mine = blocks?.find((b) => b.kind === kind && b.target.toLowerCase() === target.toLowerCase());
  const what = kind === "ip" ? `all traffic to and from ${target}` : `internet and network access for ${label}`;
  return (
    <>
      {mine
        ? <Btn sm={sm} icon="check" onClick={() => setAsk("unblock")} title="Remove the firewall rule NetworkTools added">Unblock</Btn>
        : <Btn sm={sm} kind="ghost" icon="lock" disabled={!blocks} onClick={() => setAsk("block")} title={`Block ${what} in Windows Firewall`}>{kind === "ip" ? "Block address" : "Block its network access"}</Btn>}
      {ask && <BlockDialog kind={kind} target={target} label={label} unblock={ask === "unblock" ? mine : undefined} onClose={() => setAsk(null)} onDone={load} />}
    </>
  );
}

/** The confirm step for a firewall block (or, given the rule, for removing it). Also opened from right-click menus. */
export function BlockDialog({ kind, target, label, unblock, onClose, onDone }: { kind: "ip" | "program"; target: string; label: string;
  unblock?: { name: string }; onClose: () => void; onDone?: () => void }) {
  const { toast } = useApp();
  const what = kind === "ip" ? `all traffic to and from ${target}` : `internet and network access for ${label}`;
  if (unblock) return (
    <ConfirmDialog title={`Unblock ${kind === "ip" ? target : label}?`} confirm="Unblock" danger={false}
      onClose={onClose} onConfirm={async () => { await del(`/api/firewall/blocks?name=${encodeURIComponent(unblock.name)}`); toast("Firewall rule removed"); onDone?.(); }}>
      The Windows Firewall rule "{unblock.name}" is removed.
    </ConfirmDialog>
  );
  return (
    <ConfirmDialog title={kind === "ip" ? `Block ${target}?` : `Block ${label}?`} confirm="Block"
      onClose={onClose} onConfirm={async () => { await post("/api/firewall/blocks", { kind, target, label }); toast(`Blocked ${kind === "ip" ? target : label}. Unblock any time here or in Settings > Data.`); onDone?.(); }}>
      Windows Firewall will block {what}{kind === "program" ? " (outgoing connections it starts)" : ""}. Existing connections may stay up until they close.
      This needs NetworkTools running as administrator. You can undo it with Unblock, here or in Settings &gt; Data.
    </ConfirmDialog>
  );
}

/** Settings > Data: every firewall rule NetworkTools added, with Unblock. */
export function FirewallBlocksCard() {
  const { toast } = useApp();
  const [blocks, setBlocks] = useState<any[]>([]);
  const [busy, setBusy] = useState("");
  const load = () => api<any[]>("/api/firewall/blocks").then(setBlocks).catch(() => {});
  useEffect(() => { load(); }, []);
  const remove = async (name: string) => {
    setBusy(name);
    try { await del(`/api/firewall/blocks?name=${encodeURIComponent(name)}`); toast("Firewall rule removed"); load(); }
    catch (e: any) { toast(e.message, "bad"); } finally { setBusy(""); }
  };
  return (
    <section className="card">
      <div className="card-head"><h2>Firewall blocks</h2><span className="muted" style={{ fontSize: "var(--fs-body)" }}>Added from Connections and Processes</span></div>
      {blocks.length === 0 ? <div className="muted">NetworkTools has not blocked anything.</div> : (
        <div className="col" style={{ gap: 8 }}>
          {blocks.map((b) => (
            <div key={b.name} className="row" style={{ gap: 12 }}>
              <Chip sm>{b.kind === "ip" ? "Address" : "Program"}</Chip>
              <span className="mono ellipsis" style={{ flex: 1, minWidth: 0 }} title={b.target}>{b.kind === "ip" ? b.target : (b.label || b.target)}</span>
              <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{new Date(b.created * 1000).toLocaleDateString()}</span>
              <Btn sm onClick={() => remove(b.name)} disabled={busy === b.name}>Unblock</Btn>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

/** Program file of a process: signature, SHA-256 and VirusTotal. */
export function ProgramFile({ pid, name }: { pid: number; name: string }) {
  const { toast, go } = useApp();
  const [f, setF] = useState<any>(null);
  const [err, setErr] = useState("");
  useEffect(() => { setF(null); setErr(""); api(`/api/processes/${pid}/file`).then(setF).catch((e) => setErr(e.message)); }, [pid]);
  if (err) return <div className="muted">{err}</div>;
  if (!f) return <div className="muted">Checking the program file…</div>;
  if (!f.exists) return <div className="muted">Windows did not say which file this process runs{f.path ? ` (${f.path} not found)` : ""}. Start NetworkTools as administrator to see system processes.</div>;
  if (f.error) return <div className="muted">{f.error}</div>;
  const sig = f.signature || {};
  const sigTone = sig.status === "Valid" ? "ok" : sig.status === "NotSigned" ? "warn" : sig.status === "Unknown" ? "neutral" : "bad";
  const vt = f.virustotal;
  return (
    <div className="col" style={{ gap: 12 }}>
      <div className="row wrap" style={{ gap: 8 }}>
        <Chip tone={sigTone as any} icon={sig.status === "Valid" ? "check" : "alert"}>{sig.text}{sig.signer ? `: ${sig.signer}` : ""}</Chip>
        {vt ? (vt.known
          ? <Chip tone={vt.malicious ? "bad" : vt.suspicious ? "warn" : "ok"}>VirusTotal: {vt.malicious ? `${vt.malicious} engines flag it` : vt.suspicious ? `${vt.suspicious} suspicious` : "clean"}</Chip>
          : <Chip>VirusTotal has never seen this file</Chip>) : null}
      </div>
      <div className="row" style={{ gap: 12, alignItems: "baseline" }}><span className="muted">SHA-256</span><span className="mono" style={{ wordBreak: "break-all", fontSize: "var(--fs-caption)" }}>{f.sha256}</span></div>
      <div className="row wrap" style={{ gap: 8 }}>
        <Btn sm icon="copy" onClick={() => { navigator.clipboard.writeText(f.sha256); toast("Hash copied"); }}>Copy hash</Btn>
        <a className="btn sm" href={f.vt_url} target="_blank" rel="noreferrer">Open on VirusTotal</a>
        {!f.vt_key && <button className="linkbtn" style={{ fontSize: "var(--fs-caption)" }} onClick={() => go("settings/integrations")}>Add a VirusTotal key to check here</button>}
        <BlockButton sm kind="program" target={f.path} label={name} />
      </div>
    </div>
  );
}
