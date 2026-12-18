import { useApp } from "./App";
import { AddrMenu, addrKind, DataGrid } from "./grid";
import { ctxMenu } from "./menu";
import { plural, Stats, Verdict } from "./results";
import { Chip } from "./ui";

const QUICK_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA"];
const ttlText = (t: number | null | undefined) => t === null || t === undefined ? "" : t < 120 ? `${t} s` : t < 7200 ? `${Math.round(t / 60)} min` : t < 172800 ? `${Math.round(t / 3600)} h` : `${Math.round(t / 86400)} days`;
const BAD = ["timed out", "error", "refused or failed"];

/** What a TXT record is for, from its first words. */
function txtKind(v: string): string {
  const t = v.replace(/^"|"$/g, "").toLowerCase();
  if (t.startsWith("v=spf1")) return "SPF: who may send mail";
  if (t.startsWith("v=dmarc1")) return "DMARC: mail policy";
  if (t.startsWith("v=dkim1")) return "DKIM key";
  if (/^(google|ms|facebook|apple|atlassian|docusign|adobe|zoom)[-\w]*-?(site-)?verification|^ms=/.test(t)) return "Ownership check";
  return "";
}

/** One record value laid out for its type: MX and SRV show their priority apart, addresses get the address menu. */
function Answer({ v, rtype }: { v: string; rtype: string }) {
  const parts = v.split(/\s+/);
  let pri: string | null = null, main = v, note = "";
  if (rtype === "MX" && parts.length === 2) { pri = parts[0]; main = parts[1]; }
  if (rtype === "SRV" && parts.length === 4) { pri = `${parts[0]} / ${parts[1]}`; main = `${parts[3]} : ${parts[2]}`; }
  if (rtype === "TXT") note = txtKind(v);
  if (rtype === "SOA" && parts.length === 7) { main = parts[0]; note = `admin ${parts[1].replace(".", "@").replace(/\.$/, "")} · serial ${parts[2]}`; }
  const host = main.replace(/\.$/, "").split(" ")[0];
  const kind = addrKind(host);
  return (
    <div className="dnsanswer addrcell" {...(kind ? {} : ctxMenu(() => ({ label: "Record", items: [{ icon: "copy", label: "Copy", onClick: () => navigator.clipboard.writeText(v) }] })))}>
      {pri !== null && <span className="pri">{rtype === "MX" ? "priority" : "pri / weight"}<b>{pri}</b></span>}
      <span className="val mono">{main}{note && <small className="muted" style={{ display: "block", fontFamily: "var(--font-ui)", fontSize: "var(--fs-caption)" }}>{note}</small>}</span>
      {kind && <AddrMenu value={host} kind={kind} />}
    </div>
  );
}

/** Buttons that look up the same name with another record type. */
function OtherTypes({ d, tool, params }: { d: any; tool?: string; params?: Record<string, any> }) {
  const { runTool } = useApp();
  if (!tool || !params || d.mode !== "lookup") return null;
  return (
    <div className="dnsmore" role="group" aria-label="Look up another record type">
      <span className="lbl">Look up {d.name} again for</span>
      {QUICK_TYPES.map((t) => t === d.rtype
        ? <span key={t} className="chip on" aria-current="true">{t}</span>
        : <button key={t} type="button" className="chip" onClick={() => runTool(tool, { ...params, rtype: t })} title={`${t} records of ${d.name}`}>{t}</button>)}
    </div>
  );
}

/** A lookup against one resolver: the answer itself, laid out for its record type. */
function SingleAnswer({ d, tool, params }: { d: any; tool?: string; params?: Record<string, any> }) {
  const r = d.rows[0];
  const by = `${r.resolver}${r.ip && r.ip !== "system" && !r.resolver.includes(r.ip) ? ` (${r.ip})` : ""}`;
  const facts = [`Answered by ${by}`, r.ms !== null && r.ms !== undefined ? `in ${r.ms} ms` : "", r.ttl ? `cached for ${ttlText(r.ttl)} (TTL ${r.ttl})` : ""].filter(Boolean).join(" · ");
  const verdict = r.status === "ok"
    ? <Verdict tone="ok" icon="check" title={`${d.name} has ${plural(r.values.length, `${d.rtype} record`)}`} sub={facts} />
    : r.status === "does not exist"
      ? <Verdict tone="warn" icon="alert" title={`${d.name} does not exist`} sub={`${by} says there is no such name (NXDOMAIN). Check the spelling, or whether the domain has lapsed.`} />
      : r.status === "no records"
        ? <Verdict tone="info" icon="info" title={`${d.name} has no ${d.rtype} records`} sub={`The name exists, but has no records of this type. ${facts}`} />
        : <Verdict tone="bad" icon="alert" title={`${by} ${r.status === "timed out" ? "did not answer" : "could not answer"}`}
            sub={`${r.status}${r.error ? `: ${r.error}` : ""}. Try another resolver to see whether the problem is the server or the name.`} />;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-4)" }}>
      {verdict}
      {r.values.length > 0 && <div className="dnsanswers">{r.values.map((v: string, i: number) => <Answer key={i} v={v} rtype={d.rtype} />)}</div>}
      <OtherTypes d={d} tool={tool} params={params} />
    </div>
  );
}

const flag = (cc?: string | null) => (cc && /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "");

/** One resolver: the answer laid out for its record type. Several (compare, propagation): a verdict on
 *  whether they agree, then each resolver's answer with the odd ones out marked.
 *  Right-click candidates for the native app: an answer value (Ping, Port scan, Host dossier, Copy) and a
 *  resolver row (Look up again with this resolver, Copy). */
export function DnsView({ d, tool, params }: { d: any; tool?: string; params?: Record<string, any> }) {
  const many = d.rows.length > 1;
  if (!many && d.rows.length === 1) return <SingleAnswer d={d} tool={tool} params={params} />;
  const total = d.mode === "propagation" ? d.total : d.rows.length;
  const failed = d.rows.filter((r: any) => BAD.includes(r.status)).length;
  const differ = d.rows.filter((r: any) => r.differs).length;
  const answer = d.common ? d.common.slice(0, 3).join(", ") + (d.common.length > 3 ? " …" : "") : "";
  const verdict = d.mode === "propagation"
    ? d.agree === total
      ? <Verdict tone="ok" icon="check" title={`All ${total} public resolvers have the current ${d.rtype} record for ${d.name}`} sub={answer && <>The authoritative answer is <span className="mono">{answer}</span>.</>} />
      : <Verdict tone="warn" icon="history" title={`${d.agree} of ${total} public resolvers have the current ${d.rtype} record for ${d.name}`}
          sub={<>The rest still serve an older answer{failed ? ` or did not reply (${failed})` : ""}. They catch up when their cached copy expires, at most the old record's TTL.{answer && <> Current answer: <span className="mono">{answer}</span>.</>}</>} />
    : differ
      ? <Verdict tone="warn" icon="alert" title={`${plural(differ, "resolver")} of ${total} gave a different ${d.rtype} answer for ${d.name}`}
          sub="Different answers can be normal (content networks answer by location) or a sign of filtering or hijacking. Marked rows below." />
      : <Verdict tone="ok" icon="check" title={`${d.agree} of ${total} resolvers agree on ${d.rtype} ${d.name}`} sub={<>{answer && <>Answer: <span className="mono">{answer}</span>. </>}{failed ? `${failed} did not reply.` : ""}</>} />;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--sp-4)" }}>
      {verdict}
      <Stats items={[
        { label: d.mode === "propagation" ? "up to date" : "agree", value: `${d.agree} of ${total}`, tone: d.agree === total ? "ok" : "warn" },
        { label: "different", value: differ, tone: differ ? "warn" : undefined },
        { label: "no reply", value: failed, tone: failed ? "bad" : undefined },
        { label: "fastest", value: Math.min(...d.rows.map((r: any) => r.ms ?? Infinity)) === Infinity ? "—" : Math.min(...d.rows.map((r: any) => r.ms ?? Infinity)), unit: "ms" },
      ]} />
      <DataGrid id={`dns-${d.mode}`} rows={d.rows} rowClass={(r: any) => (r.differs ? "warnrow" : "")} search={d.rows.length > 12}
        cols={[
          { key: "resolver", label: "Resolver", value: (r: any) => r.resolver, addr: false, render: (r: any) => (
            <span className="addrcell"><span className="stack"><b style={{ fontWeight: 600 }}>{r.resolver}</b><small className="mono">{r.ip}</small></span><AddrMenu value={r.ip} kind="ip" /></span>) },
          ...(d.mode === "propagation" ? [{ key: "where", label: "Where", render: (r: any) => r.where === "Authoritative" ? <Chip sm tone="accent">Authoritative</Chip> : <>{flag(r.where)} {r.where}</> }] : []),
          { key: "values", label: `Answer (${d.rtype})`, value: (r: any) => r.values.join(" "), addr: false, render: (r: any) => (
            <span className="mono" style={{ fontSize: "var(--fs-caption)" }}>{r.values.length ? r.values.map((v: string, j: number) => <div key={j} className="addrcell">{v}{addrKind(v) === "ip" && <AddrMenu value={v} kind="ip" />}</div>) : <span className="muted">{r.status}{r.error ? `: ${r.error}` : ""}</span>}</span>) },
          { key: "ttl", label: "TTL", num: true },
          { key: "ms", label: "Time", num: true, render: (r: any) => (r.ms !== null && r.ms !== undefined ? `${r.ms} ms` : "—") },
          ...(many ? [{ key: "status", label: "Status", value: (r: any) => (r.differs ? "Different" : r.status), render: (r: any) => r.status === "ok" || !["timed out", "error", "refused or failed"].includes(r.status) ? (r.differs ? <Chip sm tone="warn">Different</Chip> : <Chip sm tone="ok">Match</Chip>) : <Chip sm tone="bad">{r.status}</Chip> }] : []),
        ]} />
      <OtherTypes d={d} tool={tool} params={params} />
    </div>
  );
}

export function DnsLeakView({ d }: { d: any }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {d.verdict && <div className="banner warn"><span className="grow">{d.verdict}</span></div>}
      <div>
        <DataGrid id="dnsleak-resolvers" rows={d.resolvers} title={`Resolvers that carried your lookups out (${d.rounds} rounds)`}
          empty="No answer from Akamai or Google. DNS to the internet may be blocked."
          cols={[
            { key: "ip", label: "Resolver address", addr: "ip" },
            { key: "as_name", label: "Run by", value: (r: any) => r.as_name || "", render: (r: any) => <>{r.as_name || "—"}{r.asn ? <small className="muted"> · AS{r.asn}</small> : null}</> },
            { key: "country", label: "Country", render: (r: any) => <>{flag(r.country)} {r.country || "—"}</> },
            { key: "hits", label: "Seen", num: true },
            { key: "via", label: "Seen by", value: (r: any) => r.via.join(", ") },
          ]} />
      </div>
      {d.adapters.length > 0 && (
        <div>
          <DataGrid id="dnsleak-adapters" rows={d.adapters} title="DNS servers set on each adapter"
            cols={[
              { key: "Interface", label: "Adapter", addr: false, render: (a: any) => <span className="stack"><b style={{ fontWeight: 600 }}>{a.Interface}</b><small>{a.Description}</small></span> },
              { key: "Family", label: "Family" },
              { key: "Servers", label: "DNS servers", mono: true, value: (a: any) => (Array.isArray(a.Servers) ? a.Servers : [a.Servers]).join(", ") },
              { key: "Status", label: "Status", render: (a: any) => <>{d.vpn.includes(a.Interface) ? <Chip sm tone="accent">VPN</Chip> : null} {a.Status || "—"}</> },
            ]} />
        </div>
      )}
      <div className="muted" style={{ fontSize: "var(--fs-caption)" }}>On a VPN, every resolver above should belong to your VPN provider. If you see your ISP, DNS is leaking outside the tunnel.</div>
    </div>
  );
}
