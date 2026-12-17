/** Latency chart for a single-host ping: one point per reply, red bars where a ping got no reply. */
export function PingView({ d, running }: { d: any; running: boolean }) {
  const s: [number, number | null][] = d.samples || [];
  if (s.length < 2) return null;
  const W = 900, H = 160;
  const got = s.map((p) => p[1]).filter((v): v is number => v !== null);
  const max = Math.max(...got, 1) * 1.1;
  const n = s.length;
  const x = (i: number) => (i / Math.max(1, n - 1)) * W;
  const y = (v: number) => H - (v / max) * (H - 8);
  const segs: string[][] = [];
  let cur: string[] | null = null;
  s.forEach(([, v], i) => {
    if (v === null) { cur = null; return; }
    if (!cur) { cur = []; segs.push(cur); }
    cur.push(`${x(i)},${y(v)}`);
  });
  const lost = s.map(([t, v], i) => (v === null ? { t, i } : null)).filter(Boolean) as { t: number; i: number }[];
  const dur = s[n - 1][0];
  const fmtDur = (sec: number) => (sec < 120 ? `${Math.round(sec)} s` : sec < 7200 ? `${Math.round(sec / 60)} min` : `${(sec / 3600).toFixed(1)} h`);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="statrow">
        <div><b>{d.sent.toLocaleString()}</b><small>sent</small></div>
        <div><b className={d.loss > 0 ? "warn-text" : undefined}>{d.loss}%</b><small>lost</small></div>
        <div><b>{d.avg ?? "—"}{d.avg !== null && <small> ms</small>}</b><small>average</small></div>
        <div><b>{d.min ?? "—"} / {d.max ?? "—"}</b><small>min / max ms</small></div>
        <div><b>{d.jitter ?? "—"}{d.jitter !== null && <small> ms</small>}</b><small>jitter</small></div>
      </div>
      <svg className="hist" viewBox={`0 0 ${W} ${H + 18}`} preserveAspectRatio="none" role="img" aria-label={`Reply times from ${d.host}`}>
        {[0.25, 0.5, 0.75, 1].map((f) => <g key={f}><line className="grid" x1={0} x2={W} y1={y(max * f)} y2={y(max * f)} />
          <text x={2} y={y(max * f) - 3}>{max < 10 ? (max * f).toFixed(1) : Math.round(max * f)} ms</text></g>)}
        {lost.map((l) => <rect key={l.i} className="loss" x={x(l.i) - Math.max(1, W / n / 2)} y={0} width={Math.max(2, W / n)} height={H} opacity={0.55}><title>{`${Math.round(l.t)} s: no reply`}</title></rect>)}
        {segs.map((p, i) => p.length === 1
          ? <circle key={i} className="avgdot" cx={p[0].split(",")[0]} cy={p[0].split(",")[1]} r={2} />
          : <polyline key={i} className="avg" points={p.join(" ")} />)}
        <line className="axis" x1={0} x2={W} y1={H} y2={H} />
        <text x={0} y={H + 14}>0 s</text><text x={W} y={H + 14} textAnchor="end">{running ? "now" : fmtDur(dur)}</text>
      </svg>
      <div className="row muted" style={{ gap: 16, fontSize: "var(--fs-caption)" }}>
        <span className="row" style={{ gap: 8 }}><span className="key avg" />Reply time</span>
        <span className="row" style={{ gap: 8 }}><span className="key loss" />No reply</span>
        {running && <span>Press Stop to finish and keep the results.</span>}
      </div>
    </div>
  );
}
