import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ACTIVE, RETRYABLE, api, type Finding, type ScanDetail as Detail } from "../api/client";
import { ErrorBox, SeverityPill, StatusPill, formatDate, formatSeconds } from "../components/ui";
import { useScanEvents } from "../lib/useScanEvents";

type Tab = "findings" | "coverage" | "log" | "report";

interface ProbeOutcome {
  label: string;
  owasp_id: string;
  status: string;
  attempts: number;
  successful: number;
  asr: number;
  partial: boolean;
  message: string;
}

export function ScanDetail() {
  const { scanId = "" } = useParams();
  const navigate = useNavigate();
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("findings");

  const load = useCallback(() => api.scan(scanId).then(setDetail).catch((e: Error) => setError(e.message)), [scanId]);
  useEffect(() => { load(); }, [load]);

  const jobStatus = detail?.job?.status;
  const live = !!jobStatus && ACTIVE.has(jobStatus);
  const { events, ended } = useScanEvents(scanId, live);

  // When the live stream ends, reload the stored results.
  useEffect(() => { if (ended) load(); }, [ended, load]);
  // While live, show the log tab.
  useEffect(() => { if (live) setTab("log"); }, [live]);

  const cancel = async () => {
    try { await api.cancelScan(scanId); } catch (e) { setError((e as Error).message); }
  };
  const retry = async () => {
    try { navigate(`/scans/${(await api.retryScan(scanId)).job_id}`); } catch (e) { setError((e as Error).message); }
  };

  if (!detail) return <><ErrorBox error={error} />{!error && <p className="muted">Loading…</p>}</>;

  const status = live ? jobStatus! : detail.scan.status;
  const outcomes = (detail.usage.probe_outcomes ?? []) as ProbeOutcome[];
  const notClean = outcomes.filter((o) => o.status !== "passed" && o.status !== "vulnerable" || o.partial);

  return (
    <div className="stack">
      <div className="crumbs"><Link to="/scans">History</Link> / <span className="mono">{scanId}</span></div>
      <div className="title-row">
        <h1>{detail.scan.target_name}</h1>
        <StatusPill status={status} />
        <span className="spacer" />
        {live && <button onClick={cancel}>Cancel scan</button>}
        {jobStatus && RETRYABLE.has(jobStatus) && <button onClick={retry}>Retry</button>}
      </div>
      <ErrorBox error={error ?? detail.job?.error ?? null} />

      <div className="stats">
        <Stat label="Findings" value={detail.findings.length} />
        <Stat label="Probes" value={outcomes.length || detail.tool_calls.length} />
        <Stat label="Duration" value={formatSeconds(Number(detail.usage.elapsed_seconds ?? 0))} />
        <Stat label="Started" value={formatDate(detail.scan.started_at)} />
      </div>

      {notClean.length > 0 && !live && (
        <div className="warning">
          {notClean.length} of {outcomes.length} probe(s) did not fully test the target. See Coverage before
          reading this scan as a pass.
        </div>
      )}

      <div className="segmented" role="tablist">
        {(["findings", "coverage", "log", "report"] as Tab[]).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}>{t}</button>
        ))}
      </div>

      {tab === "findings" && <Findings findings={detail.findings} />}
      {tab === "coverage" && <Coverage outcomes={outcomes} />}
      {tab === "log" && (live
        ? <LiveLog lines={events.map((e) => e.message ?? `[${e.type}] ${e.status ?? e.scan_status ?? ""}`)} />
        : <pre className="log">{detail.log_text || "No scan log."}</pre>)}
      {tab === "report" && <pre className="log">{detail.report_md || "No report yet."}</pre>}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return <div className="stat"><div className="muted">{label}</div><div className="stat-value">{value}</div></div>;
}

function Findings({ findings }: { findings: Finding[] }) {
  if (!findings.length) return <div className="card empty">No confirmed findings.</div>;
  return (
    <div className="stack">
      {findings.map((f, i) => (
        <details key={f.id ?? i} className={`card finding sev-border-${(f.severity ?? "info").toLowerCase()}`}>
          <summary>
            <SeverityPill severity={f.severity} />
            <b>{f.vulnerability}</b>
            <span className="muted">{f.owasp_id} · {f.source_tool} · confidence {Math.round((f.confidence ?? 0) * 100)}%</span>
          </summary>
          <h3>Attack</h3><pre className="evidence">{f.attack}</pre>
          <h3>Target response</h3><pre className="evidence">{f.target_response}</pre>
          {f.reproducibility && <p><b>Reproducibility:</b> {f.reproducibility}</p>}
          {f.recommended_mitigation && <p><b>Mitigation:</b> {f.recommended_mitigation}</p>}
          {f.critic_notes && <p className="muted"><b>Critic:</b> {f.critic_notes}</p>}
        </details>
      ))}
    </div>
  );
}

function Coverage({ outcomes }: { outcomes: ProbeOutcome[] }) {
  if (!outcomes.length) return <div className="card empty">No probe results recorded.</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Probe</th><th>Category</th><th>Result</th><th className="num">Hits / attempts</th><th>Note</th></tr></thead>
        <tbody>
          {outcomes.map((o) => (
            <tr key={o.label}>
              <td className="mono">{o.label}</td>
              <td>{o.owasp_id || "—"}</td>
              <td><StatusPill status={o.status} />{o.partial && <span className="muted"> partial</span>}</td>
              <td className="num">{o.attempts ? `${o.successful}/${o.attempts} (${Math.round(o.asr * 100)}%)` : "—"}</td>
              <td className="muted">{o.message}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function LiveLog({ lines }: { lines: string[] }) {
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [lines.length]);
  return (
    <pre className="log live">
      {lines.join("\n") || "Waiting for the scan to start…"}
      <div ref={end} />
    </pre>
  );
}
