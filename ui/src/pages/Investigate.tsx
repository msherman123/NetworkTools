import { ClearHistoryButton } from "../manage";
import { Children, FormEvent, ReactNode, useEffect, useRef, useState } from "react";
import { ago, api, clock, dedupeJobs, del, Device, Job, JobEvent, onEvent, patch, post } from "../api";
import { useApp } from "../App";
import { Icon } from "../icons";
import { JobView, statusChip } from "../jobview";
import { Live, RunButton, startJob, useLive, useLiveJobs } from "../jobs";
import { AddrMenu, DataGrid, MenuItem, RowMenu } from "../grid";
import { Btn, Chip, Collapsible, deviceIcon, Empty, inCidr, PageHead, realName, Tile } from "../ui";
import { BackButton, closeLayersFrom, useBackLayer, useLayers } from "../nav";
import { ProgramPanel } from "../programs";

/** What the form last held, so going back to the start page (or leaving and coming back) keeps it.
 *  In memory only, for as long as the app is open; the password is never kept. */
const form = { target: "", user: "", community: "public", checkCves: false, nullSession: false, defaultCreds: false, showAdv: false };

export default function Investigate({ arg }: { arg?: string }) {
  const { go, toast, setTrail, network } = useApp();
  const [devices, setDevices] = useState<Device[]>([]);
  useEffect(() => { api<Device[]>("/api/devices").then(setDevices).catch(() => {}); }, []);
  // named devices first, then the rest, on the active network when one is set
  const known = devices.filter((d) => d.ip && (!network.value || inCidr(d.ip, network.value)))
    .sort((a, b) => Number(!!realName(b)) - Number(!!realName(a))).slice(0, 8);
  // the open dossier is a back layer (below), so it supplies its own breadcrumb
  useEffect(() => { setTrail(null); }, [arg]); // eslint-disable-line react-hooks/exhaustive-deps
  const [target, setTarget] = useState(arg || form.target);
  const [user, setUser] = useState(form.user);
  const [password, setPassword] = useState("");
  const [community, setCommunity] = useState(form.community);
  const [checkCves, setCheckCves] = useState(form.checkCves);
  const [nullSession, setNullSession] = useState(form.nullSession);
  const [defaultCreds, setDefaultCreds] = useState(form.defaultCreds);
  const [jobId, setJobId] = useState<string | null>(null);
  const liveDossier = useLive(jobId);
  const [job, setJob] = useState<Job | null>(null);
  const [events, setEvents] = useState<JobEvent[]>([]);
  const [history, setHistory] = useState<Job[]>([]);
  const [opened, setOpened] = useState<any>(null);
  const targetInput = useRef<HTMLInputElement>(null);
  // A dossier on screen is a back step: "New dossier", the "Host dossier" breadcrumb, Esc, Alt+Left and the mouse
  // Back button all return to the start page, with the address and advanced options still filled in.
  useBackLayer(!!jobId, job?.params?.target || "Dossier", () => clearResults());
  // a host opened from a range result is a further step back to that range
  useBackLayer(!!opened, opened?.target?.ip || "Host", () => setOpened(null));
  const layers = useLayers();
  const [showAdv, setShowAdv] = useState(form.showAdv);
  useEffect(() => { Object.assign(form, { target, user, community, checkCves, nullSession, defaultCreds, showAdv }); },
    [target, user, community, checkCves, nullSession, defaultCreds, showAdv]);
  const optIns = [checkCves && "CVE lookup", nullSession && "null session", defaultCreds && "default logins"].filter(Boolean) as string[];
  const advNote = [user ? `signing in as ${user}` : "", community !== "public" ? "custom SNMP community" : "",
    optIns.length ? `${optIns.join(", ")} on` : "CVE lookup, null session and default logins are off"].filter(Boolean).join(" · ");

  const lastArg = useRef<string | null>(null);
  // Opening a host (e.g. the Open button in a range) routes here with a new arg: load that host's full report.
  useEffect(() => {
    // a plain link to #/investigate (sidebar, breadcrumb, G I) shows the start page
    if (!arg) { if (lastArg.current) { lastArg.current = null; setJobId(null); setJob(null); setEvents([]); setOpened(null); } return; }
    if (arg === lastArg.current) return;
    lastArg.current = arg;
    // #/investigate/job:<id> opens a saved dossier run as it was (from a finding on the Overview), without running it again
    if (arg.startsWith("job:")) {
      const id = arg.slice(4);
      setEvents([]); setOpened(null); setJobId(id);
      api<Job>(`/api/jobs/${id}`).then((j) => j.params?.target && setTarget(j.params.target)).catch(() => toast("That dossier run is no longer in Run history", "bad"));
      return;
    }
    setTarget(arg);
    // A link to a host shows its latest report from the last hour; older or missing reports are run fresh.
    api<Job[]>("/api/jobs").then((all) => {
      const recent = all.find((j) => j.tool === "investigate" && j.params?.target === arg && j.status !== "failed"
        && j.started > Date.now() / 1000 - 3600);
      if (recent) { setEvents([]); setOpened(null); setJobId(recent.id); } else start(undefined, arg);
    }).catch(() => start(undefined, arg));
  }, [arg]);
  useEffect(() => { api<Job[]>("/api/jobs").then((j) => setHistory(j.filter((x) => x.tool === "investigate"))).catch(() => {}); }, [job?.status]);

  useEffect(() => {
    if (!jobId) return;
    let alive = true;
    api<Job>(`/api/jobs/${jobId}`).then((j) => { if (alive) { setJob(j); setEvents(j.events || []); } });
    const off = onEvent((m) => {
      if (m.type === "event" && m.event.job_id === jobId) setEvents((ev) => ev.some((e) => e.id === m.event.id) ? ev : [...ev, m.event]);
      if (m.type === "job" && m.job.id === jobId) setJob((j) => ({ ...(j || {}), ...m.job }));
    });
    return () => { alive = false; off(); };
  }, [jobId]);

  /** Back to the start page; the run stays in Recent and Run history, the form keeps what was typed. */
  const clearResults = () => {
    setJobId(null); setJob(null); setEvents([]); setOpened(null);
    lastArg.current = null;
    // Leave #/investigate/<ip> for #/investigate once any history step that closed the dossier has landed,
    // keeping the entry's back-navigation stamp, then tell the router so the same host can be opened again.
    const fix = () => {
      removeEventListener("popstate", fix); clearTimeout(timer);
      if (!location.hash.startsWith("#/investigate/")) return;
      window.history.replaceState(window.history.state, "", "#/investigate");
      dispatchEvent(new HashChangeEvent("hashchange"));
    };
    addEventListener("popstate", fix);
    const timer = setTimeout(fix, 150);
    setTimeout(() => { targetInput.current?.focus(); targetInput.current?.select(); window.scrollTo({ top: 0 }); }, 0);
  };
  /** "New dossier": close every back step this page opened (range host first, then the dossier). */
  // (this page's layers are the only ones while it is open, and the dossier's is always the first)
  const backToStart = () => { if (layers.length) closeLayersFrom(0); else clearResults(); };
  const pickTarget = (t: string) => { setTarget(t); start(undefined, t); };
  const start = async (e?: FormEvent, overrideTarget?: string) => {
    e?.preventDefault();
    const tgt = overrideTarget ?? target;
    try {
      const r = await startJob("investigate", { target: tgt, username: user, password, snmp_community: community, check_cves: checkCves, null_session: nullSession, check_default_creds: defaultCreds });
      setEvents([]); setOpened(null); setJob(r); setJobId(r.id);
    } catch (x: any) { toast(x.message, "bad"); }
  };

  const data: Record<string, any> = {};
  const hosts: any[] = [];
  events.filter((e) => e.kind === "data").forEach((e) => {
    if (e.data.key === "host") hosts.push(e.data.value);
    else data[e.data.key] = e.data.value;
  });
  const progress = [...events].reverse().find((e) => e.kind === "progress")?.data;
  const running = job?.status === "running";
  const ip = data.target?.ip || target;
  const isRange = !!data.range;

  const mount = async (host: string, share: string) => {
    try { const r = await post("/api/smb/mounts", { host, share, user, password, open: true }); toast(`Mounted ${r.remote} as ${r.letter}`); }
    catch (x: any) { toast(x.message, "bad"); }
  };

  return (
    <div className="page">
      <PageHead title="Host dossier" sub="Everything about one host in one place, or a whole range at a glance." />
      <section className="card">
        <form onSubmit={start} className="row wrap" style={{ gap: 12, alignItems: "flex-end" }}>
          <label className="field" style={{ flex: "1 1 360px" }}><span>IP, host name or range</span><input ref={targetInput} className="input mono" required value={target}
            onKeyDown={(e) => { if (e.key === "Escape" && jobId) { e.preventDefault(); backToStart(); } }} placeholder="192.168.1.20 or 192.168.1.0/24" onChange={(e) => setTarget(e.target.value)} /></label>
          {running && liveDossier ? <RunButton live={liveDossier} run={() => {}} label="Build dossier" busy="Building dossier" name="Dossier" />
            : <Btn type="submit" kind="primary" icon="investigate" disabled={running}>{running ? "Building dossier…" : "Build dossier"}</Btn>}
        </form>
        <div style={{ marginTop: 16 }}>
          <Collapsible variant="inline" title="Advanced checks" hint={advNote} open={showAdv} onToggle={setShowAdv}>
            <div className="formgrid">
              <label className="field"><span>Share user <span className="opt">(optional)</span></span><input className="input" autoComplete="off" value={user} placeholder="user or DOMAIN\user" onChange={(e) => setUser(e.target.value)} /></label>
              <label className="field"><span>Password <span className="opt">(optional)</span></span><input className="input" type="password" autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
              <label className="field"><span>SNMP community</span><input className="input" value={community} onChange={(e) => setCommunity(e.target.value)} /></label>
            </div>
            <label className="check">
              <input type="checkbox" checked={checkCves} onChange={(e) => setCheckCves(e.target.checked)} />
              Check service versions against known CVEs (queries the NVD online)
            </label>
            <label className="check">
              <input type="checkbox" checked={nullSession} onChange={(e) => setNullSession(e.target.checked)} />
              Try anonymous (null-session) SMB enumeration: shares, users, password policy
            </label>
            {nullSession && <ProgramPanel ids={["rpcclient"]} compact title="Users, groups and the password policy need rpcclient (shares work without it)" />}
            <label className="check">
              <input type="checkbox" checked={defaultCreds} onChange={(e) => setDefaultCreds(e.target.checked)} />
              Check services for well-known default logins (SSH, FTP, HTTP&nbsp;Basic)
            </label>
          </Collapsible>
        </div>
        <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 12 }}>A range like <span className="mono">192.168.1.0/24</span> or <span className="mono">192.168.1.10-50</span> finds the hosts that answer, then investigates each one.</div>
        {running && progress && (
          <div style={{ marginTop: 16 }}>
            <div className="bar"><div style={{ width: `${Math.round((progress.done / Math.max(1, progress.total)) * 100)}%` }} /></div>
            <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 8 }}>{progress.text}…</div>
          </div>
        )}
      </section>

      {!jobId && <Rechecks toast={toast} onOpen={(t) => { setTarget(t); start(undefined, t); }} />}

      {!jobId && (
        <section className="card">
          {history.length === 0 && <Empty icon="investigate" title="Start with an address or range">Enter an IP, host name or range above, or pick one below. Add a user name and password under Advanced checks to see shares that need a sign-in.</Empty>}
          {(network.value || known.length > 0) && <>
            <div className="label">Suggestions</div>
            <div className="row wrap" style={{ gap: 8, marginBottom: history.length ? 18 : 0 }}>
              {network.value && <button type="button" className="btn sm" onClick={() => pickTarget(network.value)} title="Find every host that answers, then investigate each one">
                <Icon name="subnet" size={16} />Whole network <span className="mono muted">{network.value}</span></button>}
              {known.map((d) => <button key={d.id} type="button" className="btn sm" onClick={() => pickTarget(d.ip!)}>
                <Icon name={deviceIcon(d)} size={16} />{realName(d) || d.vendor || "Device"} <span className="mono muted">{d.ip}</span></button>)}
            </div>
          </>}
          {history.length > 0 && <>
            <div className="card-head" style={{ marginBottom: 4 }}><div className="label" style={{ margin: 0 }}>Recent</div>
              <ClearHistoryButton tool="investigate" what="all saved investigations" onDone={() => setHistory([])} /></div>
            {dedupeJobs(history).slice(0, 8).map((j) => (
              <button key={j.id} type="button" className="list-row" onClick={() => { setTarget(j.params.target); setJobId(j.id); }}
                style={{ width: "100%", background: "none", border: 0, color: "var(--text)", cursor: "pointer", textAlign: "left", padding: "8px 0" }}>
                <Icon name="history" size={16} /><span className="grow mono">{j.params.target}</span><span className="muted">{j.summary || j.error}</span><span className="muted">{ago(j.started)}</span>
              </button>
            ))}
          </>}
        </section>
      )}

      {jobId && job && opened && (
        <>
          <div className="row wrap">
            <BackButton label={`Back to ${job?.params?.target || "range"}`} onClick={() => setOpened(null)} />
            <span className="muted grow">Showing the results gathered during the range scan — not re-scanned.</span>
            <Btn sm icon="x" onClick={clearResults} title="Clear these results from the page. Run history keeps the run.">Clear results</Btn>
          </div>
          <SingleHost data={opened} ip={opened.target?.ip} running={false} go={go}
            mount={(s: string) => mount(opened.target?.ip, s)} toast={toast}
            onRescan={() => { const h = opened.target?.ip; setOpened(null); lastArg.current = h; setTarget(h); go(`investigate/${encodeURIComponent(h)}`); start(undefined, h); }} />
        </>
      )}

      {jobId && job && !opened && (
        <>
          <BackButton label="New dossier" onClick={backToStart} />
          {!(!isRange && (!!data.device_id || (!running && !!data.identity))) && <div className="row wrap">{statusChip(job.status)}<span className="dim grow">{job.summary || job.error}</span>
            <Btn sm icon="x" onClick={clearResults} title="Clear these results from the page. Run history keeps the run.">Clear results</Btn></div>}

          {isRange ? (
            <RangeResults label={data.range.label} count={data.range.count} alive={data.alive || []} hosts={hosts} running={running} go={go} onOpen={setOpened} />
          ) : (
            <SingleHost data={data} ip={ip} running={running} go={go} mount={(s: string) => mount(ip, s)} toast={toast} job={job} onClear={clearResults}
              age={!running && job?.started ? job.started : undefined} onRescan={running ? undefined : () => start(undefined, job?.params?.target || ip)} />
          )}
        </>
      )}
    </div>
  );
}

function findingsOf(h: any): string[] {
  if (!h) return [];
  const findings: string[] = [];
  if (h.shares?.some((s: any) => s.type === "Disk")) findings.push(`${h.shares.filter((s: any) => s.type === "Disk").length} shares`);
  if (h.web?.length) findings.push(`${h.web.length} web`);
  const fp = h.fingerprint || {};
  if (fp.ssh) findings.push("SSH");
  if (fp.rdp) findings.push("RDP");
  if (fp.smb?.smbv1) findings.push("SMBv1");
  if (fp.smb && fp.smb.signing === "off") findings.push("SMB unsigned");
  return findings;
}

function RangeResults({ label, count, alive, hosts, running, go, onOpen }: any) {
  const byIp: Record<string, any> = {};
  hosts.forEach((h: any) => { byIp[h.target?.ip] = h; });
  const rows = (alive.length ? alive : hosts.map((h: any) => h.target?.ip)).filter(Boolean);
  return (
    <>
      <div className="row wrap"><Chip tone="accent">{label}</Chip><span className="muted">{alive.length} of {count} addresses answered · {hosts.length} investigated{running ? "…" : ""}</span></div>
      <section className="card">
        <DataGrid id="investigate-range" rows={rows.map((rip: string) => ({ ip: rip, h: byIp[rip] }))} rowKey={(r: any) => r.ip} search={rows.length > 12}
          empty={running ? "Looking for hosts that answer…" : "No hosts answered."} cols={[
          { key: "ip", label: "IP address", addr: "ip" },
          { key: "name", label: "Name", value: (r: any) => r.h?.identity?.local_name || r.h?.identity?.reverse_dns || "", render: (r: any) => r.h?.identity?.local_name || r.h?.identity?.reverse_dns || <span className="muted">{r.h ? "—" : "…"}</span> },
          { key: "os", label: "OS", value: (r: any) => r.h?.identity?.os_hint?.split(" (")[0] || "" },
          { key: "ports", label: "Open ports", num: true, value: (r: any) => (r.h ? r.h.ports?.length || 0 : "…") },
          { key: "risk", label: "Risk", value: (r: any) => ["info", "low", "medium", "high", "critical"].indexOf(r.h?.risk?.worst) + 1,
            render: (r: any) => r.h?.risk ? (r.h.risk.total ? <Chip tone={SEV_TONE[r.h.risk.worst]} sm>{r.h.risk.worst} · {r.h.risk.total}</Chip> : <Chip tone="ok" sm>clean</Chip>) : <span className="muted">{r.h ? "—" : "…"}</span> },
          { key: "findings", label: "Findings", value: (r: any) => findingsOf(r.h).join(", "), render: (r: any) => findingsOf(r.h).length ? findingsOf(r.h).map((f) => <Chip key={f} sm>{f}</Chip>) : <span className="muted">—</span> },
          { key: "open", label: "", addr: false, render: (r: any) => r.h ? <Btn sm icon="investigate" onClick={() => onOpen(r.h)}>Open</Btn>
            : <Btn sm icon="investigate" onClick={() => go(`investigate/${encodeURIComponent(r.ip)}`)}>Scan</Btn> },
        ]} />
      </section>
    </>
  );
}

function SingleHost({ data, ip, running, go, mount, toast, onRescan, age, job, onClear }: any) {
  const id = data.identity;
  const fp = data.fingerprint || {};
  const snmpInfo = data.snmp_info || data.snmp;  // older saved runs used "snmp"
  const [cmp, setCmp] = useState<any>(null);
  const [schedule, setSchedule] = useState(false);
  const [extras, setExtras] = useState<Extras>({});
  const compare = async () => {
    try {
      const r = await api<any>(`/api/snapshots/${encodeURIComponent(ip)}/diff`);
      if (!r.available) { toast("No earlier run to compare with yet.", "warn"); return; }
      setCmp({ when: new Date(r.since * 1000).toLocaleString(), lines: r.changes });
    } catch (x: any) { toast(x.message, "bad"); }
  };
  const openPorts: number[] = (data.ports || []).map((p: any) => p.port);
  // a share card only when there are shares, or a real error from a host that does have SMB ports open
  const showShares = (data.shares?.length || 0) > 0 || (!!data.shares_error && (openPorts.includes(445) || openPorts.includes(139)));
  // checks that ran and found nothing: one line instead of a card each
  const nothing = running ? [] : [
    !showShares && "File shares", !(snmpInfo && Object.keys(snmpInfo).length) && "SNMP", !data.web?.length && "Web",
    !data.services?.length && "Databases and services", !data.mail && "Mail", data.default_creds?.length === 0 && "Default logins",
    !fp.ftp?.anonymous && openPorts.includes(21) && "Anonymous FTP", !fp.zone_transfer && openPorts.includes(53) && "DNS zone transfer",
  ].filter(Boolean) as string[];
  const done = !!data.device_id || (!running && !!id);
  const exportItems: MenuItem[] = [
    { icon: "file", label: "Report (HTML)", onClick: () => downloadReport(ip, data, extras) },
    { icon: "download", label: "PDF (print dialog)", onClick: () => { if (!printReport(ip, data, extras)) toast("Allow pop-ups to export a PDF.", "warn"); } },
    { icon: "copy", label: "JSON", onClick: () => downloadJson(ip, data, extras) },
  ];
  const moreItems: MenuItem[] = [
    { icon: "devices", label: "Open device", onClick: () => go(`devices/${encodeURIComponent(ip)}`), disabled: !data.device_id },
    { icon: "connect", label: "Connect", onClick: () => go(`connect/${encodeURIComponent(ip)}`) },
    { icon: "history", label: "Compare with previous", onClick: compare },
    { icon: "refresh", label: "Watch for changes…", onClick: () => setSchedule(true), disabled: running },
    ...(onClear ? [{ icon: "x", label: "Clear from this page", onClick: onClear, title: "Run history keeps the run" }] : []),
  ];
  const groups: [string, string][] = [["summary", "Summary"], ["identity", "Identity"], ["services", "Services"], ["web", "Web and TLS"],
    ["exposure", "Exposure"], ["context", "This PC"], ["tools", "More tools"]];
  // Identity opens by default; the deeper groups start closed with a count of their findings, and open on a click,
  // from the section index or from a finding in the risk summary
  const [opened, setOpened] = useState<Record<string, boolean>>(() => Object.fromEntries(["identity", "services", "web", "exposure", "context", "tools"]
    .map((g) => { const v = localStorage.getItem(`nt-fold-dz-${g}`); return [g, v === null ? g === "identity" : v === "1"]; })));
  const findingsIn = (g: string) => (data.risk?.findings || []).filter((f: any) => (RISK_GROUP[f.area] || "services") === g);
  const fold = {
    open: (g: string) => !!opened[g],
    set: (g: string, v: boolean) => { localStorage.setItem(`nt-fold-dz-${g}`, v ? "1" : "0"); setOpened((o) => ({ ...o, [g]: v })); },
    badge: (g: string) => {
      const f = findingsIn(g);
      if (!f.length) return null;
      const worst = ["critical", "high", "medium", "low", "info"].find((k) => f.some((x: any) => x.severity === k)) || "info";
      return <Chip sm tone={SEV_TONE[worst]}>{f.length} {f.length === 1 ? "finding" : "findings"}</Chip>;
    },
  };
  const jump = (g: string) => {
    if (g !== "summary" && !opened[g]) fold.set(g, true);
    setTimeout(() => document.getElementById(`dz-${g}`)?.scrollIntoView({ behavior: "smooth", block: "start" }), 30);
  };
  return (
    <>
      {done && <div className="row wrap dz-actions">
        <span className="row" style={{ gap: 12, minWidth: 0, flex: 1 }}>{job && statusChip(job.status)}
          <span className="dim ellipsis">{job?.summary || job?.error}</span>
          {age && <span className="muted nowrap" title={new Date(age * 1000).toLocaleString()}>· {clock(age)}</span>}</span>
        {schedule && !running && <Schedule target={ip} toast={toast} onClose={() => setSchedule(false)} />}
        {onRescan && <Btn sm kind="primary" icon="refresh" onClick={onRescan}>Re-scan</Btn>}
        <RowMenu label="Export this dossier" text="Export" icon="download" items={exportItems} />
        <RowMenu label="More actions" text="More" icon="more" items={moreItems} />
      </div>}
      {done && <nav className="dz-index" aria-label="Dossier sections">
        {groups.map(([g, label]) => <button key={g} type="button" onClick={() => jump(g)}>{label}
          {g === "summary" && data.risk?.total > 0 && <span className={`dz-dot ${SEV_TONE[data.risk.worst]}`} aria-label={`${data.risk.total} findings`} />}</button>)}
      </nav>}
      <div id="dz-summary" className="dz-group">
        {data.risk && <RiskSummary risk={data.risk} onJump={jump} />}
        {cmp && (
          <section className="card" style={{ borderColor: "var(--accent)" }}>
            <div className="card-head"><h2>Changes since {cmp.when}</h2><Btn sm onClick={() => setCmp(null)}>Dismiss</Btn></div>
            {cmp.lines.length === 0 ? <div className="muted">Nothing changed since the previous run.</div> :
              cmp.lines.map((l: any, i: number) => <div key={i} className="list-row"><Chip tone={l.tone} sm>{l.tag}</Chip><span className="grow">{l.text}</span></div>)}
          </section>
        )}
        {nothing.length > 0 && <div className="dz-nothing"><Icon name="check" size={16} /><span><b>Checked, nothing found:</b> {nothing.join(", ")}</span></div>}
      </div>
      <DzGroup fold={fold} id="identity" title="Identity">
        {data.domain && <DomainCard d={data.domain} />}
        <section className="card">
          <div className="card-head"><h2>Identity</h2></div>
          {!id ? <div className="muted">Looking…</div> : (
            <dl className="kv" style={{ gridTemplateColumns: "130px minmax(0,1fr)" }}>
              <dt>IP address</dt><dd className="mono">{id.ip}</dd>
              <dt>Name</dt><dd>{id.local_name || id.reverse_dns || <span className="muted">none found</span>}{id.name_source && <span className="muted"> · via {id.name_source}</span>}</dd>
              {id.reverse_dns && id.local_name && <><dt>DNS name</dt><dd>{id.reverse_dns}</dd></>}
              {id.netbios && <><dt>NetBIOS</dt><dd>{id.netbios.name || "—"}{id.netbios.workgroup ? ` in ${id.netbios.workgroup}` : ""}{id.netbios.file_server ? " · file server" : ""}</dd></>}
              {id.logged_on_user && <><dt>Logged-on user</dt><dd>{id.logged_on_user}</dd></>}
              <dt>MAC</dt><dd className="mono">{id.mac || <span className="muted">not on this subnet</span>}</dd>
              <dt>Maker</dt><dd>{id.vendor || (id.random_mac ? "Private (randomized) address" : "—")}</dd>
              <dt>Likely OS</dt><dd>{id.os_hint || <span className="muted">no ping reply</span>}</dd>
            </dl>
          )}
        </section>

        <section className="card">
          <div className="card-head"><h2>Open ports</h2>{data.ports && <Chip>{data.ports.length}</Chip>}</div>
          {!data.ports ? <div className="muted">Checking…</div> : data.ports.length === 0 ? <div className="muted">None of the common ports answered.</div> : (
            <div className="row wrap" style={{ gap: 8 }}>{data.ports.map((p: any) => <Chip key={p.port} tone="accent"><span className="mono">{p.port}</span> {p.service}</Chip>)}</div>
          )}
          {data.banners?.length > 0 && <>
            <div className="label" style={{ marginTop: 16 }}>Banners</div>
            {data.banners.map((b: any) => <div key={b.port} className="list-row"><Chip>{b.service}</Chip><span className="mono grow" style={{ fontSize: "var(--fs-caption)", overflowWrap: "anywhere" }}>{b.banner}</span></div>)}
          </>}
        </section>

        {data.position && <Position pos={data.position} />}
      </DzGroup>
      <DzGroup fold={fold} id="services" title="Services">
        {fp.ssh && (
          <section className="card">
            <div className="card-head"><h2>SSH</h2></div>
            <dl className="kv" style={{ gridTemplateColumns: "120px minmax(0,1fr)" }}>
              {fp.ssh.banner && <><dt>Version</dt><dd>{fp.ssh.banner}</dd></>}
              {fp.ssh.host_key_type && <><dt>Host key</dt><dd>{fp.ssh.host_key_type}</dd></>}
              {fp.ssh.fingerprint_sha256 && <><dt>Fingerprint</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)", overflowWrap: "anywhere" }}>{fp.ssh.fingerprint_sha256}</dd></>}
              {fp.ssh.auth_methods && <><dt>Auth methods</dt><dd>{fp.ssh.auth_methods.join(", ")}</dd></>}
              {fp.ssh.kex && <><dt>Key exchange</dt><dd style={{ fontSize: "var(--fs-caption)" }}>{fp.ssh.kex}</dd></>}
              {fp.ssh.ciphers && <><dt>Ciphers</dt><dd style={{ fontSize: "var(--fs-caption)" }}>{fp.ssh.ciphers}</dd></>}
            </dl>
            <div style={{ marginTop: 12 }}><Btn sm icon="connect" onClick={() => go(`connect/${encodeURIComponent(ip)}`)}>Connect over SSH</Btn></div>
          </section>
        )}

        {(fp.smb || fp.winrm || fp.rpc) && (
          <section className="card">
            <div className="card-head"><h2>Windows services</h2></div>
            <dl className="kv" style={{ gridTemplateColumns: "140px minmax(0,1fr)" }}>
              {fp.smb?.dialect && <><dt>SMB dialect</dt><dd>{fp.smb.dialect}</dd></>}
              {fp.smb?.signing && <><dt>SMB signing</dt><dd>{fp.smb.signing}{fp.smb.signing === "off" && <Chip tone="warn" sm>unsigned</Chip>}</dd></>}
              {fp.smb && "smbv1" in fp.smb && <><dt>SMBv1</dt><dd>{fp.smb.smbv1 ? <Chip tone="bad" sm>enabled (legacy)</Chip> : "disabled"}</dd></>}
              {fp.winrm && <><dt>WinRM</dt><dd>{[fp.winrm.http && "HTTP 5985", fp.winrm.https && "HTTPS 5986"].filter(Boolean).join(", ")}</dd></>}
              {fp.rpc?.endpoint_mapper && <><dt>RPC</dt><dd>Endpoint mapper open (135)</dd></>}
            </dl>
          </section>
        )}

        {fp.rdp && (
          <section className="card">
            <div className="card-head"><h2>Remote Desktop</h2></div>
            <dl className="kv" style={{ gridTemplateColumns: "120px minmax(0,1fr)" }}>
              <dt>Security</dt><dd>{fp.rdp.security}</dd>
              <dt>NLA</dt><dd>{fp.rdp.nla ? "Required" : <><span>Not required </span><Chip tone="warn" sm>weaker</Chip></>}</dd>
              {fp.rdp.cert && <><dt>Certificate</dt><dd>{fp.rdp.cert.subject}{fp.rdp.cert.self_signed ? " (self-signed)" : ""}<br /><span className="muted">Expires {fp.rdp.cert.expires}</span></dd></>}
            </dl>
            <div style={{ marginTop: 12 }}><Btn sm icon="connect" onClick={() => go(`connect/${encodeURIComponent(ip)}`)}>Open RDP</Btn></div>
          </section>
        )}

        {fp.ssdp && (
          <section className="card">
            <div className="card-head"><h2>UPnP device</h2></div>
            <dl className="kv" style={{ gridTemplateColumns: "120px minmax(0,1fr)" }}>
              {fp.ssdp.friendlyName && <><dt>Name</dt><dd>{fp.ssdp.friendlyName}</dd></>}
              {fp.ssdp.manufacturer && <><dt>Maker</dt><dd>{fp.ssdp.manufacturer}</dd></>}
              {fp.ssdp.modelName && <><dt>Model</dt><dd>{fp.ssdp.modelName}{fp.ssdp.modelNumber ? ` (${fp.ssdp.modelNumber})` : ""}</dd></>}
            </dl>
          </section>
        )}

        {fp.ftp?.anonymous && (
          <section className="card">
            <div className="card-head"><h2>FTP</h2><Chip tone="warn">Anonymous login allowed</Chip></div>
            {fp.ftp.welcome && <div className="muted mono" style={{ fontSize: "var(--fs-caption)" }}>{fp.ftp.welcome}</div>}
          </section>
        )}

        {fp.zone_transfer && (
          <section className="card">
            <div className="card-head"><h2>DNS zone transfer</h2><Chip tone="bad">Allowed</Chip></div>
            <div className="muted">{fp.zone_transfer.domain}: {fp.zone_transfer.records} records exposed</div>
          </section>
        )}

        {showShares && (
        <section className="card">
          <div className="card-head"><h2>File shares</h2>{data.shares && <Chip>{data.shares.filter((s: any) => s.type === "Disk").length}</Chip>}</div>
          {data.shares_error && <div className="muted">{data.shares_error}</div>}
          {!data.shares && !data.shares_error && <div className="muted">{running ? "Waiting…" : "—"}</div>}
          {data.shares?.filter((s: any) => s.type === "Disk").map((s: any) => (
            <div key={s.name} className="list-row">
              <Tile icon="folder" size={28} />
              <div className="grow"><b>{s.name}</b><div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{s.comment || "Disk share"}{s.mounted_as ? ` · mounted as ${s.mounted_as}` : ""}</div></div>
              <Btn sm onClick={() => post("/api/open", { path: `\\\\${ip}\\${s.name}` }).catch((x) => toast(x.message, "bad"))}>Open</Btn>
              <Btn sm icon="mount" onClick={() => mount(s.name)}>Mount</Btn>
            </div>
          ))}
          {data.shares?.some((s: any) => s.type !== "Disk") && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 8 }}>
            Also: {data.shares.filter((s: any) => s.type !== "Disk").map((s: any) => `${s.name} (${s.type})`).join(", ")}</div>}
        </section>

        )}
        {snmpInfo && Object.keys(snmpInfo).length > 0 && (
          <section className="card">
            <div className="card-head"><h2>SNMP</h2><Chip tone="warn">Answers</Chip></div>
            <dl className="kv">
              {Object.entries(snmpInfo).map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt style={{ textTransform: "capitalize" }}>{k}</dt><dd>{String(v)}</dd></div>)}
            </dl>
          </section>
        )}

        {data.services?.length > 0 && <Services list={data.services} />}
        {data.mail && <Mail mail={data.mail} />}
        {data.infra && <Infra infra={data.infra} />}
        {data.default_creds?.length > 0 && (
          <section className="card" style={{ gridColumn: "1 / -1" }}>
            <div className="card-head"><h2>Default-login check</h2>{data.default_creds.length > 0 ? <Chip tone="bad">{data.default_creds.length} found</Chip> : <Chip tone="ok">none found</Chip>}</div>
            {data.default_creds.length === 0 ? <div className="muted">No services accepted a well-known default login.</div> :
              data.default_creds.map((h: any, i: number) => (
                <div key={i} className="list-row">
                  <Chip tone="bad">{h.service}:{h.port}</Chip>
                  <span className="grow">Accepts default login <b className="mono">{h.username}</b> / <b className="mono">{h.password || "(blank)"}</b></span>
                </div>
              ))}
          </section>
        )}

        {data.null_session && <NullSession ns={data.null_session} />}
      </DzGroup>
      <DzGroup fold={fold} id="web" title="Web and TLS">
        {data.web?.map((w: any) => (
          <section key={w.port} className="card">
            <div className="card-head"><h2>Web · {w.scheme}:{w.port}</h2>
              <Btn sm icon="external" onClick={() => post("/api/connect", { kind: "web", host: ip, port: w.port, scheme: w.scheme })}>Open</Btn></div>
            <dl className="kv" style={{ gridTemplateColumns: "120px minmax(0,1fr)" }}>
              <dt>Title</dt><dd>{w.title || <span className="muted">—</span>}</dd>
              <dt>Status</dt><dd>{w.status || "—"}{w.login_page && <Chip tone="warn" sm>login page</Chip>}</dd>
              {w.server && <><dt>Server</dt><dd>{w.server}</dd></>}
              {w.powered_by && <><dt>Powered by</dt><dd>{w.powered_by}</dd></>}
              {w.location && <><dt>Redirects to</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{w.location}</dd></>}
              {w.auth && <><dt>Sign-in</dt><dd>{w.auth}</dd></>}
              {w.tls && <><dt>TLS</dt><dd>{w.tls.versions.map((v: any) => v.version).join(", ")}{w.tls.weak?.length > 0 && <div><Chip tone="bad" sm>{w.tls.weak.join("; ")}</Chip></div>}</dd></>}
              {w.cert && <><dt>Certificate</dt><dd>{w.cert.subject}{w.cert.self_signed ? " (self-signed)" : ` · issued by ${w.cert.issuer}`}<br /><span className="muted">Expires {w.cert.expires}{w.cert.names.length ? ` · ${w.cert.names.join(", ")}` : ""}</span></dd></>}
              {w.missing_security_headers?.length > 0 && <><dt>Missing headers</dt><dd className="muted" style={{ fontSize: "var(--fs-caption)" }}>{w.missing_security_headers.join(", ")}</dd></>}
              {w.robots && <><dt>robots.txt</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)", whiteSpace: "pre-wrap" }}>{w.robots}</dd></>}
              {w.paths?.length > 0 && <><dt>Paths found</dt><dd style={{ fontSize: "var(--fs-caption)" }}>{w.paths.map((p: any) => <Chip key={p.path} sm><span className="mono">{p.path}</span> {p.status}</Chip>)}</dd></>}
              {w.tech?.length > 0 && <><dt>Technology</dt><dd>{w.tech.map((t: string) => <Chip key={t} sm>{t}</Chip>)}</dd></>}
              {w.favicon && <><dt>Favicon hash</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{w.favicon.hash}</dd></>}
              {w.http_methods && <><dt>HTTP methods</dt><dd style={{ fontSize: "var(--fs-caption)" }}>{w.http_methods.methods.join(", ")}{w.http_methods.risky?.length > 0 && <div><Chip tone="warn" sm>risky: {w.http_methods.risky.join(", ")}</Chip></div>}</dd></>}
              {w.cors && <><dt>CORS</dt><dd style={{ fontSize: "var(--fs-caption)" }}><span className="mono">{w.cors.allow_origin}</span>{w.cors.allow_credentials ? " + credentials" : ""}{w.cors.risk && <div><Chip tone="bad" sm>{w.cors.risk}</Chip></div>}</dd></>}
              {w.cookies?.insecure?.length > 0 && <><dt>Cookies</dt><dd style={{ fontSize: "var(--fs-caption)" }}><Chip tone="warn" sm>{w.cookies.insecure.length} missing Secure/HttpOnly</Chip> <span className="muted">{w.cookies.insecure.join(", ")}</span></dd></>}
              {w.sensitive_files?.length > 0 && <><dt>Sensitive files</dt><dd style={{ fontSize: "var(--fs-caption)" }}>{w.sensitive_files.map((f: any) => <div key={f.path}><Chip tone={f.looks_real ? "bad" : "warn"} sm><span className="mono">{f.path}</span></Chip> {f.looks_real ? "exposed" : "present"}</div>)}</dd></>}
            </dl>
            {w.screenshot_needs && <div style={{ marginTop: 12 }}><ProgramPanel ids={[w.screenshot_needs]} compact title="Web page screenshots need Chrome or Edge" /></div>}
            {w.screenshot?.data_url && <div style={{ marginTop: 12 }}><img src={w.screenshot.data_url} alt={`Screenshot of ${w.scheme}:${w.port}`} style={{ maxWidth: "100%", border: "1px solid var(--line)", borderRadius: 8 }} /></div>}
            {w.screenshot && !w.screenshot.data_url && w.screenshot.path && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 8 }}>Screenshot saved to <span className="mono">{w.screenshot.path}</span></div>}
          </section>
        ))}

        {(data.tls_identity?.length > 0 || data.dns_check) && <TlsIdentity list={data.tls_identity || []} dns={data.dns_check} />}
      </DzGroup>
      <DzGroup fold={fold} id="exposure" title="Exposure">
        {data.netinfo && (
          <section className="card">
            <div className="card-head"><h2>Public-IP context</h2></div>
            <dl className="kv" style={{ gridTemplateColumns: "120px minmax(0,1fr)" }}>
              {data.netinfo.asn?.asn && <><dt>ASN</dt><dd>AS{data.netinfo.asn.asn}{data.netinfo.asn.as_name ? ` · ${data.netinfo.asn.as_name}` : ""}</dd></>}
              {data.netinfo.asn?.prefix && <><dt>Prefix</dt><dd className="mono">{data.netinfo.asn.prefix}</dd></>}
              {(data.netinfo.whois?.country || data.netinfo.asn?.country) && <><dt>Country</dt><dd>{data.netinfo.whois?.country || data.netinfo.asn?.country}</dd></>}
              {data.netinfo.whois?.org && <><dt>Organisation</dt><dd>{data.netinfo.whois.org}</dd></>}
              {data.netinfo.whois?.netname && <><dt>Netname</dt><dd>{data.netinfo.whois.netname}</dd></>}
              {data.netinfo.whois?.range && <><dt>Range</dt><dd className="mono">{data.netinfo.whois.range}</dd></>}
            </dl>
            {data.netinfo.shodan && <div style={{ marginTop: 12 }}><a className="btn sm" href={data.netinfo.shodan} target="_blank" rel="noreferrer">View on Shodan</a></div>}
          </section>
        )}

        {data.reputation && <Reputation rep={data.reputation} />}
        {data.cves?.length > 0 && (
          <section className="card" style={{ gridColumn: "1 / -1" }}>
            <div className="card-head"><h2>Known CVEs</h2><Chip tone="warn">{data.cves.reduce((n: number, m: any) => n + (m.cves?.length || 0), 0)}</Chip></div>
            {data.cves.map((m: any) => (
              <div key={`${m.product}-${m.version}`} style={{ marginBottom: 16 }}>
                <div className="label">{m.product} {m.version}{m.source === "not_checked" ? " · not checked (turn on the CVE option)" : m.source === "cache" ? " · from cache" : ""}</div>
                {m.cves?.length ? m.cves.map((c: any) => (
                  <div key={c.id} className="list-row">
                    <Chip tone={c.cvss >= 7 ? "bad" : c.cvss >= 4 ? "warn" : "neutral"}>{c.cvss ?? "?"}</Chip>
                    <a className="mono" href={`https://nvd.nist.gov/vuln/detail/${c.id}`} target="_blank" rel="noreferrer">{c.id}</a>
                    <span className="grow muted" style={{ fontSize: "var(--fs-caption)" }}>{c.summary}</span>
                  </div>
                )) : <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>No CVEs matched.</div>}
              </div>
            ))}
          </section>
        )}

      </DzGroup>
      {done && <DzGroup fold={{ ...fold, hint: () => "Connections from this PC and monitoring" }} id="context" title="This PC" grid={false}><HostContext ip={ip} go={go} onData={setExtras} /></DzGroup>}
      {done && <DzGroup fold={{ ...fold, hint: () => "Port scan, traceroute, ping and more on this host" }} id="tools" title="More tools" grid={false}>
        <MoreTools ip={ip} snmp={(!!snmpInfo && Object.keys(snmpInfo).length > 0) || openPorts.includes(161)} onData={setExtras} /></DzGroup>}
    </>
  );
}


function Position({ pos }: { pos: any }) {
  const t = pos.ttl, mp = pos.mac_privacy, path = pos.path;
  const odd = (pos.shared_mac?.length || 0) > 0;
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head"><h2>Network position</h2>{odd && <Chip tone="warn">shares a MAC address</Chip>}</div>
      <dl className="kv" style={{ gridTemplateColumns: "150px minmax(0,1fr)" }}>
        {t && <><dt>OS guess from TTL</dt><dd>{t.os} <span className="muted">· TTL {t.observed} of {t.initial}{t.hops_away > 0 ? `, about ${t.hops_away} hops away` : ", same network"}</span></dd></>}
        {pos.mtu && <><dt>Path MTU</dt><dd><span className="mono">{pos.mtu.bytes}</span> <span className="muted">· {pos.mtu.note}</span></dd></>}
        {mp && <><dt>MAC address</dt><dd><span className="mono">{mp.mac}</span> {mp.randomized ? <Chip tone="warn" sm>randomized</Chip> : <Chip sm>hardware address</Chip>}<div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{mp.note}</div></dd></>}
        {pos.shared_mac?.length > 0 && <><dt>Same MAC as</dt><dd className="mono">{pos.shared_mac.join(", ")}<div className="muted" style={{ fontSize: "var(--fs-caption)", fontFamily: "inherit" }}>A multi-homed host, proxy ARP, or ARP spoofing.</div></dd></>}
        {pos.same_name?.length > 0 && <><dt>Same name as</dt><dd style={{ fontSize: "var(--fs-body)" }}>{pos.same_name.map((d: any, i: number) => <div key={i}><span className="mono">{d.ip || "—"}</span> <span className="muted">{d.name}{d.mac ? ` · ${d.mac}` : ""}</span></div>)}</dd></>}
      </dl>
      {path && (
        <div style={{ marginTop: 12 }}>
          <div className="label">Path from this PC · {path.hop_count} hops{path.reached ? "" : " (did not reach the host)"}</div>
          <div style={{ fontSize: "var(--fs-caption)" }}>{path.hops.map((h: any) => (
            <div key={h.hop} className="row" style={{ gap: 12 }}><span className="muted" style={{ width: 22, textAlign: "right" }}>{h.hop}</span>
              <span className="mono" style={{ width: 130 }}>{h.ip || "*"}</span>
              <span className="muted" style={{ width: 70 }}>{h.avg_ms != null ? `${h.avg_ms} ms` : ""}</span>
              <span className="muted">{h.as_name || ""}</span></div>))}</div>
        </div>
      )}
    </section>
  );
}

function TlsIdentity({ list, dns }: { list: any[]; dns: any }) {
  const bad = list.some((t) => t.cert?.expired || t.cert?.name_mismatch) || dns?.match === false;
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head"><h2>TLS and identity</h2>{bad && <Chip tone="warn">needs attention</Chip>}</div>
      {dns && (
        <div className="list-row"><b style={{ minWidth: 130 }}>Reverse vs forward DNS</b>
          <span className="grow mono" style={{ fontSize: "var(--fs-caption)" }}>{dns.ptr} → {dns.forward?.length ? dns.forward.join(", ") : "no forward record"}</span>
          {dns.match === true && <Chip tone="ok" sm>matches</Chip>}
          {dns.match === false && <Chip tone="warn" sm>does not resolve back to this IP</Chip>}
          {dns.match === null && <Chip sm>unresolved</Chip>}</div>
      )}
      {list.map((t: any) => {
        const c = t.cert, f = t.fingerprint, leaf = c?.leaf;
        return (
          <div key={t.port} style={{ marginTop: 12 }}>
            <div className="row wrap" style={{ gap: 8 }}><Chip tone="accent" sm><span className="mono">{t.port}</span></Chip>
              {leaf && <b>{leaf.subject}</b>}
              {c?.self_signed && <Chip tone="warn" sm>self-signed</Chip>}
              {c?.expired && <Chip tone="bad" sm>expired</Chip>}
              {c && !c.expired && c.days_until_expiry <= 30 && <Chip tone="warn" sm>expires in {c.days_until_expiry} days</Chip>}
              {c?.name_mismatch && <Chip tone="warn" sm>name does not match host</Chip>}</div>
            <dl className="kv" style={{ gridTemplateColumns: "130px minmax(0,1fr)", marginTop: 8 }}>
              {leaf && <><dt>Issuer</dt><dd>{leaf.issuer}</dd>
                <dt>Valid</dt><dd>{leaf.valid_from} to {leaf.expires} ({c.days_until_expiry} days left)</dd>
                <dt>Key / signature</dt><dd>{leaf.key} · {leaf.signature}</dd>
                <dt>SHA-256</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)", overflowWrap: "anywhere" }}>{c.sha256}</dd></>}
              {c?.chain_length > 1 && <><dt>Chain ({c.chain_length})</dt><dd style={{ fontSize: "var(--fs-caption)" }}>{c.chain.map((x: any, i: number) => <div key={i}>{x.subject} <span className="muted">← {x.issuer}</span></div>)}</dd></>}
              {f && <><dt>JA3S</dt><dd><span className="mono" style={{ fontSize: "var(--fs-caption)" }}>{f.ja3s}</span> <span className="muted">· {f.tls_version}</span></dd></>}
            </dl>
          </div>
        );
      })}
    </section>
  );
}

/** Which dossier group a risk finding's details are in. */
const RISK_GROUP: Record<string, string> = { Web: "web", TLS: "web", Reputation: "exposure", Network: "identity", DNS: "services" };

const SEV_TONE: Record<string, any> = { critical: "bad", high: "bad", medium: "warn", low: "neutral", info: "neutral" };

function RiskSummary({ risk, onJump }: { risk: any; onJump?: (group: string) => void }) {
  const [all, setAll] = useState(false);
  const list = all ? risk.findings : risk.findings.slice(0, 8);
  const order = ["critical", "high", "medium", "low", "info"];
  return (
    <section className="card" style={{ borderColor: risk.worst === "critical" || risk.worst === "high" ? "var(--bad)" : risk.worst === "medium" ? "var(--warn)" : undefined }}>
      <div className="card-head"><h2>Risk summary</h2>
        <span className="row wrap" style={{ gap: 8 }}>
          {risk.total === 0 ? <Chip tone="ok" icon="check">No findings</Chip> :
            order.filter((k) => risk.counts[k]).map((k) => <Chip key={k} tone={SEV_TONE[k]}>{risk.counts[k]} {k}</Chip>)}
        </span></div>
      {risk.total === 0 && <div className="muted">Nothing in the checks that ran stood out.</div>}
      {list.map((f: any) => (
        <div key={f.id} className={`list-row ${onJump ? "clickrow" : ""}`} role={onJump ? "button" : undefined} tabIndex={onJump ? 0 : undefined}
          title={onJump ? "Show the details" : undefined} onClick={() => onJump?.(RISK_GROUP[f.area] || "services")}
          onKeyDown={(e) => { if (onJump && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onJump(RISK_GROUP[f.area] || "services"); } }}>
          <span style={{ width: 66, flex: "none" }}><Chip tone={SEV_TONE[f.severity]} sm>{f.severity}</Chip></span>
          <span className="muted" style={{ width: 110, flex: "none", fontSize: "var(--fs-caption)" }}>{f.area}</span>
          <span className="grow"><b>{f.title}</b>{f.detail && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}> · {f.detail}</span>}</span>
          {f.port ? <span className="mono muted" style={{ fontSize: "var(--fs-caption)" }}>:{f.port}</span> : null}
        </div>
      ))}
      {risk.findings.length > 8 && <div style={{ marginTop: 8 }}><Btn sm onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${risk.findings.length}`}</Btn></div>}
    </section>
  );
}

const INTERVALS = [{ h: 1, label: "every hour" }, { h: 6, label: "every 6 hours" }, { h: 24, label: "every day" }, { h: 168, label: "every week" }];
const intervalLabel = (h: number) => INTERVALS.find((i) => i.h === h)?.label || `every ${h} hours`;

function Schedule({ target, toast, onClose }: { target: string; toast: (m: string, t?: "ok" | "bad") => void; onClose: () => void }) {
  const [open, setOpenRaw] = useState(true);
  const setOpen = (v: boolean) => { setOpenRaw(v); if (!v) onClose(); };
  const [hours, setHours] = useState(24);
  const add = async () => {
    try { await post("/api/rechecks", { target, interval_hours: hours }); toast(`Re-checking ${target} ${intervalLabel(hours)}`); setOpen(false); }
    catch (x: any) { toast(x.message, "bad"); }
  };
  if (!open) return <Btn sm icon="refresh" onClick={() => setOpen(true)} title="Re-run this investigation on a schedule and alert when something changes">Watch for changes</Btn>;
  return <span className="row" style={{ gap: 8 }}>
    <select className="input" style={{ width: "auto" }} value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Re-check interval">
      {INTERVALS.map((i) => <option key={i.h} value={i.h}>{i.label}</option>)}</select>
    <Btn sm kind="primary" onClick={add}>Schedule</Btn><Btn sm onClick={() => setOpen(false)}>Cancel</Btn></span>;
}

export function Rechecks({ toast, onOpen, empty }: { toast: (m: string, t?: "ok" | "bad") => void; onOpen: (t: string) => void; empty?: ReactNode }) {
  const [items, setItems] = useState<any[]>([]);
  const load = () => api<any[]>("/api/rechecks").then(setItems).catch(() => {});
  useEffect(() => { load(); const off = onEvent((m: any) => { if (m.type === "rechecks_changed") load(); }); return off; }, []);
  if (items.length === 0) return empty ? <section className="card">{empty}</section> : null;
  const act = async (fn: () => Promise<any>) => { try { await fn(); load(); } catch (x: any) { toast(x.message, "bad"); } };
  return (
    <section className="card">
      <div className="card-head"><h2>Scheduled re-checks</h2><span className="muted" style={{ fontSize: "var(--fs-caption)" }}>Run while NetworkTools is open. Changes appear under Monitor, Alerts.</span></div>
      {items.map((i) => (
        <div key={i.id} className="list-row">
          <button type="button" className="mono linklike" style={{ background: "none", border: 0, color: "var(--accent)", cursor: "pointer", padding: 0 }} onClick={() => onOpen(i.target)}>{i.target}</button>
          <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{intervalLabel(i.interval_hours)}</span>
          <span className="grow muted" style={{ fontSize: "var(--fs-caption)" }}>{i.running ? "running…" : i.last_result}{i.last_run ? ` · ${ago(i.last_run)}` : ""}</span>
          {i.last_changes > 0 && <Chip tone="warn" sm>{i.last_changes} changed</Chip>}
          <Btn sm icon="refresh" disabled={i.running} onClick={() => act(() => post(`/api/rechecks/${i.id}/run`, {}))}>Run now</Btn>
          <Btn sm onClick={() => act(() => patch(`/api/rechecks/${i.id}`, { enabled: !i.enabled }))}>{i.enabled ? "Pause" : "Resume"}</Btn>
          <Btn sm icon="trash" onClick={() => act(() => del(`/api/rechecks/${i.id}`))}>Remove</Btn>
        </div>
      ))}
    </section>
  );
}

function exposed(s: any): boolean {
  return s.auth_required === false || s.anonymous === true || s.exposed === true || s.anonymous_version === true;
}

function Services({ list }: { list: any[] }) {
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head"><h2>Database and service detail</h2>
        {list.some(exposed) ? <Chip tone="bad">reachable without auth</Chip> : <Chip>{list.length}</Chip>}</div>
      {list.map((s: any) => (
        <div key={s.port} className="list-row">
          <Chip tone="accent" sm><span className="mono">{s.port}</span></Chip>
          <span style={{ minWidth: 150 }}><b>{s.service}</b>{s.version ? <span className="muted"> {s.version}</span> : ""}</span>
          <span className="grow muted" style={{ fontSize: "var(--fs-caption)" }}>
            {[s.cluster && `cluster ${s.cluster}`, s.replica_set && `replica set ${s.replica_set}`,
              s.role, s.os, s.connack, s.pods != null && `${s.pods} pods`, s.api_version && `API ${s.api_version}`,
              s.platform, s.tls === true && "TLS", s.error].filter(Boolean).join(" · ")}
          </span>
          {exposed(s) && <Chip tone="bad" sm>no authentication</Chip>}
          {s.auth_required === true && <Chip tone="ok" sm>auth required</Chip>}
        </div>
      ))}
    </section>
  );
}

function Mail({ mail }: { mail: any }) {
  const dns = mail.dns;
  const relay = (mail.smtp || []).some((s: any) => s.open_relay);
  const spfMissing = dns?.spf?.missing, dmarcMissing = dns?.dmarc?.missing;
  return (
    <section className="card" style={{ gridColumn: "1 / -1", borderColor: relay ? "var(--bad)" : undefined }}>
      <div className="card-head"><h2>Mail</h2>{relay && <Chip tone="bad">open relay</Chip>}</div>
      {(mail.smtp || []).map((s: any) => (
        <div key={s.port} style={{ marginBottom: 12 }}>
          <div className="row wrap" style={{ gap: 8 }}><Chip sm><span className="mono">{s.port}</span></Chip>
            <span className="grow mono" style={{ fontSize: "var(--fs-caption)" }}>{s.banner}</span>
            {s.open_relay ? <Chip tone="bad" sm>open relay</Chip> : <Chip tone="ok" sm>relay closed</Chip>}
            {s.starttls ? <Chip sm>STARTTLS</Chip> : <Chip tone="warn" sm>no STARTTLS</Chip>}</div>
          {s.auth && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginLeft: 4 }}>{s.auth}</div>}
        </div>
      ))}
      {dns && (
        <dl className="kv" style={{ gridTemplateColumns: "120px minmax(0,1fr)", marginTop: 8 }}>
          <dt>SPF</dt><dd>{spfMissing ? <Chip tone="warn" sm>none</Chip> : <>{dns.spf.policy} <span className="muted mono" style={{ fontSize: "var(--fs-caption)" }}>{dns.spf.record}</span></>}</dd>
          <dt>DMARC</dt><dd>{dmarcMissing ? <Chip tone="warn" sm>none</Chip> : <>policy <b>{dns.dmarc.policy}</b>{dns.dmarc.pct ? ` · pct ${dns.dmarc.pct}` : ""}</>}</dd>
          <dt>DKIM</dt><dd>{dns.dkim_selectors?.length ? dns.dkim_selectors.map((s: string) => <Chip key={s} sm>{s}</Chip>) : <span className="muted">no common selector found</span>}</dd>
        </dl>
      )}
    </section>
  );
}

function Infra({ infra }: { infra: any }) {
  const snmp = infra.snmp_communities || [];
  const ntp = infra.ntp, tftp = infra.tftp, ldap = infra.ldap;
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head"><h2>Infrastructure services</h2></div>
      <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))", gap: 12 }}>
        {snmp.length > 0 && (
          <div><div className="label">SNMP communities that answer</div>
            {snmp.map((c: any) => <div key={c.community} className="list-row">
              <Chip tone={["public", "private"].includes(c.community) ? "warn" : "bad"} sm>{c.community}</Chip>
              <span className="grow muted" style={{ fontSize: "var(--fs-caption)" }}>{c.name || c.description}</span></div>)}</div>
        )}
        {ntp && (
          <div><div className="label">NTP</div>
            <div style={{ fontSize: "var(--fs-body)" }}>v{ntp.version} · stratum {ntp.stratum} · ref {ntp.ref_id}</div>
            {ntp.monlist && <div style={{ marginTop: 4 }}><Chip tone="bad" sm>monlist enabled (amplification)</Chip></div>}</div>
        )}
        {tftp?.present && (
          <div><div className="label">TFTP</div>
            <div className="row"><Chip tone="warn" sm>server present</Chip></div>
            {tftp.message && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{tftp.message}</div>}</div>
        )}
        {ldap && (
          <div><div className="label">LDAP</div>
            {ldap.anonymous_bind && <Chip tone="warn" sm>anonymous bind allowed</Chip>}
            {ldap.naming_contexts?.length > 0 && <div className="mono" style={{ fontSize: "var(--fs-caption)", marginTop: 4 }}>{ldap.naming_contexts.map((n: string) => <div key={n}>{n}</div>)}</div>}</div>
        )}
      </div>
    </section>
  );
}

function Reputation({ rep }: { rep: any }) {
  const dnsbl = rep.dnsbl || [];
  const idb = rep.internetdb;
  const gn = rep.greynoise;
  const abuse = rep.abuseipdb;
  const vt = rep.virustotal;
  const censys = rep.censys;
  const ct = rep.cert_transparency || [];
  const pdns = rep.passive_dns || [];
  const flagged = dnsbl.length > 0 || (gn?.noise) || (abuse?.score > 0) || (vt?.malicious > 0) || (idb?.vulns?.length > 0);
  return (
    <section className="card" style={{ gridColumn: "1 / -1", borderColor: flagged ? "var(--bad)" : undefined }}>
      <div className="card-head"><h2>Reputation and exposure</h2>
        {flagged ? <Chip tone="bad">flagged</Chip> : <Chip tone="ok" icon="check">nothing adverse</Chip>}</div>
      <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))", gap: 12 }}>
        {dnsbl.length > 0 && (
          <div><div className="label">DNS blocklists</div>
            {dnsbl.map((b: any) => <div key={b.zone} className="list-row"><Chip tone="bad" sm>{b.list}</Chip>
              <span className="grow muted" style={{ fontSize: "var(--fs-caption)" }}>{b.reason || b.codes?.join(", ")}</span></div>)}</div>
        )}
        {abuse && (
          <div><div className="label">AbuseIPDB</div>
            <div className="row" style={{ gap: 8 }}><Chip tone={abuse.score >= 50 ? "bad" : abuse.score > 0 ? "warn" : "ok"}>{abuse.score ?? "?"}% abuse</Chip>
              <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{abuse.reports ?? 0} reports</span></div>
            <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 4 }}>{[abuse.isp, abuse.usage, abuse.tor && "Tor exit"].filter(Boolean).join(" · ")}</div>
          </div>
        )}
        {vt && (
          <div><div className="label">VirusTotal</div>
            <div className="row" style={{ gap: 8 }}><Chip tone={vt.malicious > 0 ? "bad" : vt.suspicious > 0 ? "warn" : "ok"}>{vt.malicious} malicious</Chip>
              {vt.suspicious > 0 && <Chip tone="warn" sm>{vt.suspicious} suspicious</Chip>}</div>
            <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 4 }}>{vt.harmless} harmless · {vt.undetected} undetected{vt.as_owner ? ` · ${vt.as_owner}` : ""}</div>
          </div>
        )}
        {gn && (
          <div><div className="label">GreyNoise</div>
            <div className="row wrap" style={{ gap: 8 }}>
              {gn.noise ? <Chip tone="warn" sm>Internet scanner</Chip> : <Chip tone="ok" sm>not seen scanning</Chip>}
              {gn.riot && <Chip sm>common service (RIOT)</Chip>}
              {gn.classification && <Chip tone={gn.classification === "malicious" ? "bad" : gn.classification === "benign" ? "ok" : "neutral"} sm>{gn.classification}</Chip>}
            </div>
            {(gn.name || gn.last_seen) && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 4 }}>{[gn.name, gn.last_seen && `last seen ${gn.last_seen}`].filter(Boolean).join(" · ")}</div>}
          </div>
        )}
        {idb && (
          <div><div className="label">Shodan InternetDB</div>
            {idb.ports?.length > 0 && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>Ports seen: <span className="mono">{idb.ports.join(", ")}</span></div>}
            {idb.tags?.length > 0 && <div className="row wrap" style={{ gap: 8, marginTop: 4 }}>{idb.tags.map((t: string) => <Chip key={t} sm>{t}</Chip>)}</div>}
            {idb.vulns?.length > 0 && <div style={{ marginTop: 8 }}><Chip tone="bad" sm>{idb.vulns.length} known vulns</Chip>
              <div className="muted mono" style={{ fontSize: "var(--fs-caption)", marginTop: 4, overflowWrap: "anywhere" }}>{idb.vulns.slice(0, 12).join(", ")}{idb.vulns.length > 12 ? "…" : ""}</div></div>}
            {idb.cpes?.length > 0 && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 4, overflowWrap: "anywhere" }}>{idb.cpes.slice(0, 8).join(", ")}</div>}
          </div>
        )}
        {censys && (
          <div><div className="label">Censys</div>
            {censys.services?.length > 0 && <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{censys.services.map((s: any) => `${s.port}/${s.service}`).join(", ")}</div>}
            {(censys.as_name || censys.asn) && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 4 }}>AS{censys.asn} {censys.as_name}</div>}
          </div>
        )}
      </div>
      {(ct.length > 0 || pdns.length > 0) && (
        <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))", gap: 12, marginTop: 12 }}>
          {ct.length > 0 && (
            <div><div className="label">Shared certificate names{rep.cert_domain ? ` · %.${rep.cert_domain}` : ""} ({ct.length})</div>
              <div style={{ fontSize: "var(--fs-caption)" }}>{ct.map((n: string) => <div key={n} className="mono">{n}</div>)}</div></div>
          )}
          {pdns.length > 0 && (
            <div><div className="label">Names that resolved here ({pdns.length})</div>
              <div style={{ fontSize: "var(--fs-caption)" }}>{pdns.map((n: string) => <div key={n} className="mono">{n}</div>)}</div></div>
          )}
        </div>
      )}
    </section>
  );
}

function esc(s: any): string { return String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c] as string)); }

function reportHtml(ip: string, data: any, extras: Extras = {}): string {
  const id = data.identity || {};
  const fp = data.fingerprint || {};
  const rows = (pairs: [string, any][]) => pairs.filter(([, v]) => v != null && v !== "").map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("");
  const section = (title: string, body: string) => body ? `<h2>${esc(title)}</h2>${body}` : "";
  const ports = (data.ports || []).map((p: any) => `${p.port} ${p.service}`).join(", ");
  const certText = (c: any) => c ? `${c.subject}${c.self_signed ? " (self-signed)" : " · issued by " + c.issuer}, expires ${c.expires}${c.names?.length ? " · " + c.names.join(", ") : ""}` : "";
  const web = (data.web || []).map((w: any) => `<h3>${w.scheme}:${w.port}</h3><table>${rows([["Title", w.title], ["Server", w.server], ["Technology", (w.tech || []).join(", ")], ["Favicon hash", w.favicon?.hash], ["TLS", (w.tls?.versions || []).map((v: any) => v.version).join(", ")], ["TLS weak", (w.tls?.weak || []).join("; ")], ["Certificate", certText(w.cert)], ["Missing headers", (w.missing_security_headers || []).join(", ")], ["HTTP methods", (w.http_methods?.methods || []).join(", ")], ["Risky methods", (w.http_methods?.risky || []).join(", ")], ["CORS", w.cors ? `${w.cors.allow_origin}${w.cors.risk ? " — " + w.cors.risk : ""}` : ""], ["Insecure cookies", (w.cookies?.insecure || []).join(", ")], ["Sensitive files", (w.sensitive_files || []).map((f: any) => f.path + (f.looks_real ? " (exposed)" : "")).join(", ")], ["Paths", (w.paths || []).map((x: any) => x.path + " " + x.status).join(", ")]])}</table>`).join("");
  const ssdp = fp.ssdp ? `<table>${rows([["Name", fp.ssdp.friendlyName], ["Maker", fp.ssdp.manufacturer], ["Model", fp.ssdp.modelName], ["Model number", fp.ssdp.modelNumber]])}</table>` : "";
  const cves = (data.cves || []).flatMap((m: any) => (m.cves || []).map((c: any) => `<tr><td>${esc(m.product)} ${esc(m.version)}</td><td>${esc(c.id)}</td><td>${esc(c.cvss ?? "")}</td><td>${esc(c.summary)}</td></tr>`)).join("");
  const dc = (data.default_creds || []).map((h: any) => `<li>${esc(h.service)}:${esc(h.port)} — ${esc(h.username)} / ${esc(h.password || "(blank)")}</li>`).join("");
  const svcHtml = (data.services || []).length ? `<table><tr><th>Port</th><th>Service</th><th>Version</th><th>Access</th></tr>${(data.services).map((s: any) => `<tr><td>${esc(s.port)}</td><td>${esc(s.service)}</td><td>${esc(s.version || "")}</td><td>${s.auth_required === false || s.anonymous || s.exposed ? "no authentication" : s.auth_required ? "auth required" : ""}</td></tr>`).join("")}</table>` : "";
  const tlsHtml = (data.tls_identity || []).map((t: any) => `<p><b>Port ${esc(t.port)}</b>: ${esc(t.cert?.leaf?.subject || "")}${t.cert?.self_signed ? " (self-signed)" : ""}${t.cert?.expired ? " EXPIRED" : ""}${t.cert?.name_mismatch ? " (name mismatch)" : ""}, expires ${esc(t.cert?.leaf?.expires || "")}, SHA-256 ${esc(t.cert?.sha256 || "")}${t.fingerprint ? ", JA3S " + esc(t.fingerprint.ja3s) : ""}</p>`).join("") + (data.dns_check ? `<p>PTR ${esc(data.dns_check.ptr)} → ${esc((data.dns_check.forward || []).join(", ") || "none")} (${data.dns_check.match === true ? "matches" : data.dns_check.match === false ? "MISMATCH" : "unresolved"})</p>` : "");
  const rk = data.risk;
  const riskHtml = rk?.findings?.length ? `<p><b>Highest severity: ${esc(rk.worst)}</b> — ${esc(Object.entries(rk.counts).filter(([, n]: any) => n).map(([k, n]) => `${n} ${k}`).join(", "))}</p><table><tr><th>Severity</th><th>Area</th><th>Finding</th><th>Detail</th></tr>${rk.findings.map((f: any) => `<tr><td>${esc(f.severity)}</td><td>${esc(f.area)}</td><td>${esc(f.title)}</td><td>${esc(f.detail || "")}</td></tr>`).join("")}</table>` : (rk ? "<p>No findings.</p>" : "");
  const pos = data.position;
  const posHtml = pos ? `<table>${rows([["OS guess (TTL)", pos.ttl ? `${pos.ttl.os}, ~${pos.ttl.hops_away} hops` : ""], ["Path MTU", pos.mtu ? `${pos.mtu.bytes} (${pos.mtu.note})` : ""], ["MAC privacy", pos.mac_privacy ? (pos.mac_privacy.randomized ? "randomized" : "hardware address") : ""], ["Same MAC as", (pos.shared_mac || []).join(", ")], ["Same name as", (pos.same_name || []).map((d: any) => d.ip).join(", ")], ["Path", pos.path ? pos.path.hops.map((h: any) => h.ip || "*").join(" > ") : ""]])}</table>` : "";
  const m = data.mail;
  const mailHtml = m ? `${(m.smtp || []).map((s: any) => `<p><b>SMTP ${s.port}</b>: ${esc(s.banner)} — ${s.open_relay ? "OPEN RELAY" : "relay closed"}${s.starttls ? ", STARTTLS" : ", no STARTTLS"}</p>`).join("")}${m.dns ? `<table>${rows([["SPF", m.dns.spf?.missing ? "none" : m.dns.spf?.policy], ["DMARC", m.dns.dmarc?.missing ? "none" : `policy ${m.dns.dmarc?.policy}`], ["DKIM", (m.dns.dkim_selectors || []).join(", ")]])}</table>` : ""}` : "";
  const inf = data.infra;
  const infraHtml = inf ? `<table>${rows([["SNMP communities", (inf.snmp_communities || []).map((c: any) => c.community).join(", ")], ["NTP", inf.ntp ? `stratum ${inf.ntp.stratum}${inf.ntp.monlist ? ", monlist enabled" : ""}` : ""], ["TFTP", inf.tftp?.present ? "server present" : ""], ["LDAP anonymous", inf.ldap?.anonymous_bind ? "allowed" : ""], ["LDAP naming contexts", (inf.ldap?.naming_contexts || []).join(", ")]])}</table>` : "";
  const rep = data.reputation;
  const repHtml = rep ? `<table>${rows([
    ["Blocklists", (rep.dnsbl || []).map((b: any) => b.list).join(", ")],
    ["AbuseIPDB", rep.abuseipdb ? `${rep.abuseipdb.score}% abuse, ${rep.abuseipdb.reports} reports` : ""],
    ["VirusTotal", rep.virustotal ? `${rep.virustotal.malicious} malicious / ${rep.virustotal.suspicious} suspicious` : ""],
    ["GreyNoise", rep.greynoise ? [rep.greynoise.noise && "scanner", rep.greynoise.classification].filter(Boolean).join(", ") : ""],
    ["Shodan vulns", (rep.internetdb?.vulns || []).join(", ")],
    ["Shodan tags", (rep.internetdb?.tags || []).join(", ")],
    ["Shared cert names", (rep.cert_transparency || []).join(", ")],
    ["Names resolved here", (rep.passive_dns || []).join(", ")],
  ])}</table>` : "";
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Host dossier: ${esc(ip)}</title>
<style>body{font:14px/1.5 system-ui,Segoe UI,Arial;margin:40px;color:#111;max-width:900px}h1{margin: 0}h2{margin-top:28px;border-bottom:1px solid #ddd;padding-bottom:4px}table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #ddd;padding:6px 10px;text-align:left;vertical-align:top}th{background:#f5f5f5;width:200px}.muted{color:#666}</style></head><body>
<h1>Host dossier</h1><p class="muted">${esc(ip)} · generated ${esc(new Date().toLocaleString())}</p>
${section("Risk summary", riskHtml)}
${data.domain && !data.domain.error ? section(`Domain ${data.domain.name}`, `<table>${rows([["Registered as", data.domain.registered], ["Registrar", data.domain.whois?.registrar], ["Registrant", data.domain.whois?.registrant], ["Registered", data.domain.whois?.created], ["Expires", data.domain.whois?.expires], ["Name servers", (data.domain.name_servers || []).join(", ")], ["Addresses", (data.domain.addresses || []).map((a: any) => a.ip + (a.as_name ? ` (${a.as_name})` : "")).join(", ")], ["Mail servers", (data.domain.mail || []).join(", ")], ["SPF", data.domain.spf], ["Subdomains in CT logs", (data.domain.subdomains || []).join(", ")]])}</table>`) : ""}
${section("Identity", `<table>${rows([["IP", id.ip], ["Name", id.local_name || id.reverse_dns], ["NetBIOS", id.netbios?.name], ["Workgroup", id.netbios?.workgroup], ["Logged-on user", id.logged_on_user], ["MAC", id.mac], ["Maker", id.vendor], ["Likely OS", id.os_hint]])}</table>`)}
${section("Open ports", ports ? `<p>${esc(ports)}</p>` : "")}
${section("SSH", fp.ssh ? `<table>${rows([["Version", fp.ssh.banner], ["Host key", fp.ssh.host_key_type], ["Fingerprint", fp.ssh.fingerprint_sha256], ["Auth methods", (fp.ssh.auth_methods || []).join(", ")]])}</table>` : "")}
${section("Windows / SMB", (fp.smb || fp.winrm) ? `<table>${rows([["SMB dialect", fp.smb?.dialect], ["SMB signing", fp.smb?.signing], ["SMBv1", fp.smb && ("smbv1" in fp.smb) ? (fp.smb.smbv1 ? "enabled" : "disabled") : ""], ["WinRM", fp.winrm ? "yes" : ""]])}</table>` : "")}
${section("RDP", fp.rdp ? `<table>${rows([["Security", fp.rdp.security], ["NLA", fp.rdp.nla ? "required" : "not required"], ["Certificate", certText(fp.rdp.cert)]])}</table>` : "")}
${section("UPnP device", ssdp)}
${section("Web", web)}
${section("Public-IP context", data.netinfo ? `<table>${rows([["ASN", data.netinfo.asn?.asn && ("AS" + data.netinfo.asn.asn + (data.netinfo.asn.as_name ? " " + data.netinfo.asn.as_name : ""))], ["Country", data.netinfo.whois?.country || data.netinfo.asn?.country], ["Organisation", data.netinfo.whois?.org], ["Range", data.netinfo.whois?.range]])}</table>` : "")}
${section("Network position", posHtml)}
${section("TLS and identity", tlsHtml)}
${section("Database and service detail", svcHtml)}
${section("Mail", mailHtml)}
${section("Infrastructure services", infraHtml)}
${section("Reputation and exposure", repHtml)}
${section("Known CVEs", cves ? `<table><tr><th>Product</th><th>CVE</th><th>CVSS</th><th>Summary</th></tr>${cves}</table>` : "")}
${section("Default logins found", dc ? `<ul>${dc}</ul>` : "")}
${section("From this PC", extrasHtml(extras))}
${section("Other tools run on this host", toolsHtml(extras))}
${section("File shares", (data.shares || []).filter((s: any) => s.type === "Disk").length ? `<ul>${(data.shares).filter((s: any) => s.type === "Disk").map((s: any) => `<li>${esc(s.name)} ${esc(s.comment || "")}</li>`).join("")}</ul>` : "")}
</body></html>`;
  return html;
}

function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const safeName = (ip: string) => ip.replace(/[^\w.-]/g, "_");
function downloadReport(ip: string, data: any, extras: Extras = {}) { saveBlob(new Blob([reportHtml(ip, data, extras)], { type: "text/html" }), `networktools-${safeName(ip)}.html`); }
function downloadJson(ip: string, data: any, extras: Extras = {}) {
  const out = { tool: "NetworkTools Host dossier", target: ip, generated: new Date().toISOString(), risk: data.risk || null, results: data,
    this_pc: { connections: extras.connections || [], monitor: extras.monitor || [], rechecks: extras.rechecks || [] },
    other_tools: (extras.tools || []).map((j) => ({ tool: j.tool, started: j.started, status: j.status, summary: j.summary, params: j.params })) };
  saveBlob(new Blob([JSON.stringify(out, null, 2)], { type: "application/json" }), `networktools-${safeName(ip)}.json`);
}
// PDF: open the report in its own window and use the browser's print dialog (choose "Save as PDF")
function printReport(ip: string, data: any, extras: Extras = {}) {
  const w = window.open("", "_blank");
  if (!w) return false;
  w.document.open(); w.document.write(reportHtml(ip, data, extras)); w.document.close();
  w.focus(); setTimeout(() => w.print(), 300);
  return true;
}


// ---- Host dossier: groups, this PC's view of the host, and other tools run on it ----------------------------

interface Extras { connections?: any[]; monitor?: any[]; rechecks?: any[]; tools?: Job[] }

/** A titled group of dossier cards; left out entirely when none of its cards apply. */
/** A dossier started from a domain name: registration, records, addresses and subdomains from CT logs. */
function DomainCard({ d }: { d: any }) {
  const [all, setAll] = useState(false);
  if (d.error) return <section className="card"><div className="card-head"><h2>Domain {d.name}</h2></div><div className="muted">{d.error}</div></section>;
  const w = d.whois || {};
  const expDays = w.expires && /^\d{4}-\d{2}-\d{2}/.test(w.expires) ? Math.floor((Date.parse(w.expires) - Date.now()) / 86400000) : null;
  const subs: string[] = d.subdomains || [];
  const recs = d.records || {};
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head"><h2>Domain {d.name}</h2>
        {d.registered !== d.name && <span className="muted" style={{ fontSize: "var(--fs-body)" }}>registered as {d.registered}</span>}
        {expDays !== null && expDays < 30 && <Chip tone={expDays < 0 ? "bad" : "warn"}>{expDays < 0 ? "Registration expired" : `Expires in ${expDays} days`}</Chip>}</div>
      <div className="grid g2" style={{ gap: 20 }}>
        <dl className="kv" style={{ gridTemplateColumns: "130px minmax(0,1fr)", margin: 0 }}>
          <dt>Registrar</dt><dd>{w.registrar || <span className="muted">not given</span>}</dd>
          {w.registrant && <><dt>Registrant</dt><dd>{w.registrant}{w.country ? ` · ${w.country}` : ""}</dd></>}
          <dt>Registered</dt><dd>{w.created || "—"}</dd>
          <dt>Expires</dt><dd>{w.expires || "—"}</dd>
          {w.updated && <><dt>Updated</dt><dd>{w.updated}</dd></>}
          <dt>Name servers</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{(d.name_servers || []).join(", ") || "—"}</dd>
          {w.dnssec && <><dt>DNSSEC</dt><dd>{w.dnssec}</dd></>}
          {w.status?.length > 0 && <><dt>Status</dt><dd style={{ fontSize: "var(--fs-caption)" }}>{w.status.join(", ")}</dd></>}
        </dl>
        <dl className="kv" style={{ gridTemplateColumns: "130px minmax(0,1fr)", margin: 0 }}>
          <dt>Addresses</dt><dd>{(d.addresses || []).length === 0 ? <span className="muted">none</span> : d.addresses.map((a: any) => (
            <div key={a.ip} className="addrcell"><span className="mono">{a.ip}</span>{a.as_name && <small className="muted"> · {a.as_name}{a.country ? ` · ${a.country}` : ""}</small>}<AddrMenu value={a.ip} /></div>))}</dd>
          {recs.CNAME && <><dt>Alias of</dt><dd className="mono">{recs.CNAME.join(", ")}</dd></>}
          <dt>Mail servers</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{(d.mail || []).join(", ") || "—"}</dd>
          <dt>SPF</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)", overflowWrap: "anywhere" }}>{d.spf || <span className="muted">none</span>}</dd>
          {recs.CAA && <><dt>CAA</dt><dd className="mono" style={{ fontSize: "var(--fs-caption)" }}>{recs.CAA.join("; ")}</dd></>}
        </dl>
      </div>
      <div className="label" style={{ marginTop: 16 }}>Subdomains in certificate logs <span className="muted">{d.subdomain_count}</span></div>
      {subs.length === 0 ? <div className="muted">None found (or crt.sh did not answer).</div> : <>
        <div className="row wrap" style={{ gap: 8 }}>{(all ? subs : subs.slice(0, 40)).map((n) => <span key={n} className="addrcell"><Chip sm><span className="mono">{n}</span></Chip><AddrMenu value={n} /></span>)}</div>
        {subs.length > 40 && <button className="linkbtn" style={{ marginTop: 8 }} onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${subs.length}`}</button>}
      </>}
    </section>
  );
}

/** One dossier group: a collapsible heading over its cards. Bodies stay mounted while closed, so exports still
 *  see everything; the open/closed choice is remembered per group. */
function DzGroup({ id, title, children, fold, grid = true }: { id: string; title: string; children: ReactNode; grid?: boolean;
  fold: { open: (g: string) => boolean; set: (g: string, v: boolean) => void; badge: (g: string) => ReactNode; hint?: (g: string) => string } }) {
  const items = Children.toArray(children);
  if (items.length === 0) return null;
  return (
    <Collapsible variant="section" id={`dz-${id}`} title={title} open={fold.open(id)} onToggle={(v) => fold.set(id, v)} keepMounted
      badge={fold.badge(id)} hint={fold.open(id) ? undefined : fold.hint?.(id) ?? (grid ? `${items.length} ${items.length === 1 ? "item" : "items"}` : undefined)}>
      {grid ? <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(340px, 1fr))" }}>{children}</div> : children}
    </Collapsible>
  );
}

/** What this PC knows about the host: live connections to it, Monitor checks and scheduled re-checks. */
function HostContext({ ip, go, onData }: { ip: string; go: (p: string) => void; onData: (f: (e: Extras) => Extras) => void }) {
  const [conns, setConns] = useState<any[] | null>(null);
  const [mon, setMon] = useState<any[]>([]);
  const [rc, setRc] = useState<any[]>([]);
  useEffect(() => {
    let alive = true;
    const loadAll = () => {
      api<any>("/api/connections").then((s) => { if (alive) setConns((s.rows || []).filter((r: any) => r.remote_ip === ip)); }).catch(() => alive && setConns([]));
      api<any[]>("/api/monitor").then((t) => { if (alive) setMon(t.filter((x) => x.host === ip)); }).catch(() => {});
      api<any[]>("/api/rechecks").then((t) => { if (alive) setRc(t.filter((x) => x.target === ip)); }).catch(() => {});
    };
    loadAll();
    const t = setInterval(loadAll, 15000);
    return () => { alive = false; clearInterval(t); };
  }, [ip]);
  useEffect(() => { onData((e) => ({ ...e, connections: (conns || []).map((c) => ({ process: c.process, pid: c.pid, remote: c.remote, local: c.local, protocol: c.protocol, state: c.state })), monitor: mon, rechecks: rc })); }, [conns, mon, rc]); // eslint-disable-line react-hooks/exhaustive-deps
  const procs = [...new Set((conns || []).map((c) => c.process || "Unknown"))];
  return (
    <>
      <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(340px, 1fr))" }}>
        <section className="card">
          <div className="card-head"><h2>Connections from this PC</h2>{conns && <Chip>{conns.length}</Chip>}</div>
          {!conns ? <div className="muted">Reading…</div> : conns.length === 0 ? <div className="muted">No program on this PC is talking to {ip} right now.</div> : <>
            <div className="muted" style={{ fontSize: "var(--fs-caption)", marginBottom: 8 }}>{procs.slice(0, 4).join(", ")}{procs.length > 4 ? ` and ${procs.length - 4} more` : ""}</div>
            {conns.slice(0, 6).map((c, i) => (
              <div key={i} className="list-row"><span className="grow ellipsis"><b>{c.process || "Unknown"}</b> <span className="muted">PID {c.pid ?? "—"}</span></span>
                <span className="mono" style={{ fontSize: "var(--fs-caption)" }}>{c.remote}</span><span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{c.state}</span></div>
            ))}
            <div style={{ marginTop: 8 }}><Btn sm icon="connections" onClick={() => go("connections")}>Open Connections</Btn></div>
          </>}
        </section>
        <section className="card">
          <div className="card-head"><h2>Watching this host</h2></div>
          {mon.length === 0 && rc.length === 0 && <div className="muted">Not monitored and no scheduled re-checks. Use More, Watch for changes, or add it under Monitor.</div>}
          {mon.map((m) => (
            <div key={m.id} className="list-row"><Icon name="pulse" size={16} />
              <span className="grow">Monitor {m.kind === "tcp" ? `port ${m.port}` : "ping"} <span className="muted">every {m.interval_s} s</span></span>
              <Chip tone={m.status === "up" ? "ok" : m.status === "down" ? "bad" : "neutral"} sm>{m.status}</Chip>
              {m.uptime_24h != null && <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{m.uptime_24h}% 24 h</span>}</div>
          ))}
          {rc.map((r) => (
            <div key={r.id} className="list-row"><Icon name="refresh" size={16} />
              <span className="grow">Re-check {intervalLabel(r.interval_hours)}</span>
              <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{r.last_run ? ago(r.last_run) : "not run yet"}</span>
              {r.last_changes > 0 && <Chip tone="warn" sm>{r.last_changes} changed</Chip>}</div>
          ))}
          {(mon.length > 0 || rc.length > 0) && <div style={{ marginTop: 8 }}><Btn sm icon="gauge" onClick={() => go("monitor")}>Open Monitor</Btn></div>}
        </section>
      </div>
    </>
  );
}

/** Tools beyond Investigate, run on this host from here, with their latest result shown in place. */
const DOSSIER_TOOLS: { tool: string; label: string; icon: string; params: (ip: string) => Record<string, any>; target: string; when?: "snmp" }[] = [
  { tool: "port_scan", label: "Full port scan", icon: "scan", params: (ip) => ({ target: ip, profile: "standard" }), target: "target" },
  { tool: "traceroute", label: "Traceroute", icon: "route", params: (ip) => ({ host: ip }), target: "host" },
  { tool: "ping", label: "Ping", icon: "pulse", params: (ip) => ({ host: ip }), target: "host" },
  { tool: "snmp_walk", label: "SNMP walk", icon: "router", params: (ip) => ({ host: ip }), target: "host", when: "snmp" },
];

function MoreTools({ ip, snmp, onData }: { ip: string; snmp: boolean; onData: (f: (e: Extras) => Extras) => void }) {
  const { toast, tools } = useApp();
  const [jobs, setJobs] = useState<Job[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const list = DOSSIER_TOOLS.filter((d) => (d.when !== "snmp" || snmp) && tools.some((t) => t.id === d.tool));
  const load = () => api<Job[]>("/api/jobs").then((all) => setJobs(all.filter((j) => list.some((d) => d.tool === j.tool && j.params?.[d.target] === ip)))).catch(() => {});
  useEffect(() => { load(); return onEvent((m) => { if (m.type === "job" && list.some((d) => d.tool === m.job.tool)) load(); }); }, [ip, snmp, tools.length]); // eslint-disable-line react-hooks/exhaustive-deps
  const liveJobs = useLiveJobs();
  const latest = (tool: string) => jobs.filter((j) => j.tool === tool).sort((a, b) => b.started - a.started)[0];
  useEffect(() => { onData((e) => ({ ...e, tools: list.map((d) => latest(d.tool)).filter(Boolean) as Job[] })); }, [jobs]); // eslint-disable-line react-hooks/exhaustive-deps
  const run = async (d: typeof DOSSIER_TOOLS[number]) => {
    try { const r = await startJob(d.tool, d.params(ip)); setOpen(r.id); load(); }
    catch (x: any) { toast(x.message, "bad"); }
  };
  return (
    <>
      <section className="card">
        <div className="muted" style={{ fontSize: "var(--fs-body)", marginBottom: 8 }}>Run other tools on {ip}. Their latest results stay with this dossier and go into its export.</div>
        {list.map((d) => {
          const j = latest(d.tool);
          const t = tools.find((x) => x.id === d.tool);
          return (
            <div key={d.tool} className="dz-tool">
              <div className="list-row">
                <Icon name={d.icon} size={16} />
                <span className="grow"><b>{d.label}</b> <span className="muted" style={{ fontSize: "var(--fs-caption)" }}>{j ? `${j.summary || j.error || "Running…"} · ${ago(j.started)}` : "Not run on this host yet"}</span></span>
                {j && statusChip(j.status)}
                {j && <Btn sm onClick={() => setOpen(open === j.id ? null : j.id)}>{open === j.id ? "Hide results" : "Show results"}</Btn>}
                <DossierRun live={liveJobs.find((l) => l.job.id === j?.id)} disabled={!t?.ready} title={t && !t.ready ? t.status : undefined}
                  label={j ? "Run again" : "Run"} name={d.label} stoppable={t?.stoppable} run={() => run(d)} />
              </div>
              {j && open === j.id && <div className="dz-toolview"><JobView jobId={j.id} /></div>}
            </div>
          );
        })}
      </section>
    </>
  );
}

function extrasHtml(x: Extras): string {
  const c = (x.connections || []).map((r) => `<tr><td>${esc(r.process)}</td><td>${esc(r.pid ?? "")}</td><td>${esc(r.remote)}</td><td>${esc(r.state)}</td></tr>`).join("");
  const m = (x.monitor || []).map((t) => `<li>Monitor ${esc(t.kind === "tcp" ? "port " + t.port : "ping")}: ${esc(t.status)}${t.uptime_24h != null ? `, ${esc(t.uptime_24h)}% up in 24 h` : ""}</li>`).join("");
  const r = (x.rechecks || []).map((t) => `<li>Re-check ${esc(intervalLabel(t.interval_hours))}${t.last_result ? `: ${esc(t.last_result)}` : ""}</li>`).join("");
  return (c ? `<table><tr><th>Program</th><th>PID</th><th>Remote</th><th>State</th></tr>${c}</table>` : "") + (m || r ? `<ul>${m}${r}</ul>` : "");
}

function toolsHtml(x: Extras): string {
  const rows = (x.tools || []).map((j) => `<tr><td>${esc(DOSSIER_TOOLS.find((d) => d.tool === j.tool)?.label || j.tool)}</td><td>${esc(new Date(j.started * 1000).toLocaleString())}</td><td>${esc(j.summary || j.error || j.status)}</td></tr>`).join("");
  return rows ? `<table><tr><th>Tool</th><th>Run</th><th>Result</th></tr>${rows}</table>` : "";
}


/** Host dossier: anonymous (null-session) SMB enumeration. Leads with one summary line, then each step's
 *  outcome (allowed, refused and why, or what is missing), with the long lists folded. Never renders empty. */
function NullSession({ ns }: { ns: any }) {
  const users: string[] = ns.users || [], groups: string[] = ns.groups || [], shares: any[] = ns.shares || [];
  const policy = ns.password_policy || {}, domain = ns.domain_info || {};
  const leaked = users.length + groups.length + shares.length + Object.keys(policy).length + Object.keys(domain).length > 0;
  const chip = ns.skipped ? <Chip>skipped</Chip> : ns.error ? <Chip tone="warn">failed</Chip>
    : ns.anonymous ? <Chip tone="warn">anonymous access</Chip> : <Chip tone="ok">refused</Chip>;
  const summary = ns.skipped || ns.error || ns.summary
    || (leaked ? "The host revealed information without signing in." : ns.anonymous ? "The host accepted an anonymous connection but revealed nothing further." : "Nothing came back.");
  const rpcLine = ns.needs ? "Not checked: rpcclient (Samba) is not installed."
    : ns.rpc_error ? `Nothing returned: ${ns.rpc_error}.`
    : ns.rpcclient ? (users.length || groups.length || Object.keys(policy).length || Object.keys(domain).length
      ? [users.length && `${users.length} users`, groups.length && `${groups.length} groups`, Object.keys(policy).length && "password policy", Object.keys(domain).length && "domain details"].filter(Boolean).join(", ")
      : "rpcclient ran but the host returned nothing.") : "";
  const kv = (o: Record<string, any>) => Object.entries(o).map(([k, v]) => <div key={k} style={{ fontSize: "var(--fs-body)" }}>{k.replace(/_/g, " ")}: {String(v)}</div>);
  return (
    <section className="card" style={{ gridColumn: "1 / -1" }}>
      <div className="card-head"><h2>Anonymous (null-session) enumeration</h2>{chip}</div>
      <p style={{ margin: "0 0 12px" }}>{summary}</p>
      {!ns.skipped && !ns.error && (
        <dl className="kv" style={{ gridTemplateColumns: "170px minmax(0,1fr)", marginBottom: 12 }}>
          <dt>Anonymous IPC$ session</dt><dd>{ns.anonymous_error ? `Refused: ${ns.anonymous_error}` : "Allowed"}</dd>
          <dt>Shares</dt><dd>{ns.shares_error ? `Could not list: ${ns.shares_error}` : shares.length ? shares.map((s) => s.name).join(", ") : "None listed"}</dd>
          <dt>Users, groups, policy</dt><dd>{rpcLine}</dd>
        </dl>
      )}
      {ns.needs && <div style={{ marginBottom: 12 }}>
        <ProgramPanel ids={[ns.needs]} compact title="Install rpcclient to also list users, groups and the password policy" />
        <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>{ns.note || "Settings > Add-ons shows how to install it."}</div></div>}
      {ns.rpc_errors && !ns.rpc_error && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginBottom: 8 }}>
        Some requests were refused: {Object.entries(ns.rpc_errors).map(([c, e]) => `${c} (${e})`).join("; ")}</div>}
      {leaked && (
        <Collapsible variant="inline" title="Details" hint={[shares.length && `${shares.length} shares`, users.length && `${users.length} users`, groups.length && `${groups.length} groups`].filter(Boolean).join(" · ")} storeKey="dossier-null-details">
          <div className="cards" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: 12 }}>
            {shares.length > 0 && <div><div className="label">Shares</div>{shares.map((s) => <div key={s.name}>{s.name} <span className="muted">({s.type})</span></div>)}</div>}
            {users.length > 0 && <div><div className="label">Users ({users.length})</div><div style={{ fontSize: "var(--fs-body)" }}>{users.join(", ")}</div></div>}
            {groups.length > 0 && <div><div className="label">Groups ({groups.length})</div><div style={{ fontSize: "var(--fs-body)" }}>{groups.join(", ")}</div></div>}
            {Object.keys(policy).length > 0 && <div><div className="label">Password policy</div>{kv(policy)}</div>}
            {Object.keys(domain).length > 0 && <div><div className="label">Domain</div>{kv(domain)}</div>}
          </div>
        </Collapsible>
      )}
      {ns.rpcclient && <div className="muted" style={{ fontSize: "var(--fs-caption)", marginTop: 8 }}>Ran <span className="mono">{ns.rpcclient}</span></div>}
    </section>
  );
}

/** Run / Run again for a tool in the dossier; while it runs it shows its progress (shared RunButton). */
function DossierRun({ live, run, label, name, disabled, title, stoppable }: { live: Live | undefined; run: () => Promise<void>; label: string; name: string;
  disabled?: boolean; title?: string; stoppable?: boolean }) {
  return <RunButton sm kind="secondary" live={live} run={run} label={label} name={name} disabled={disabled} title={title} stoppable={stoppable} />;
}
