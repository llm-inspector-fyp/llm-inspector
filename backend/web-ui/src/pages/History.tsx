import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ACTIVE, api, type ScanSummary } from "../api/client";
import { ErrorBox, StatusPill, formatDate, formatSeconds } from "../components/ui";

const FILTERS = ["all", "active", "completed", "partial", "failed"] as const;
type Filter = (typeof FILTERS)[number];

function matches(s: ScanSummary, f: Filter): boolean {
  const status = s.job_status && ACTIVE.has(s.job_status) ? s.job_status : s.status;
  if (f === "all") return true;
  if (f === "active") return ACTIVE.has(status);
  if (f === "failed") return ["failed", "cancelled", "interrupted"].includes(status);
  return status === f;
}

export function History() {
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");

  useEffect(() => {
    let timer: number | undefined;
    const load = () =>
      api.scans()
        .then((s) => {
          setScans(s);
          // keep refreshing while anything is still running
          if (s.some((x) => ACTIVE.has(x.job_status ?? x.status))) timer = window.setTimeout(load, 4000);
        })
        .catch((e: Error) => setError(e.message));
    load();
    return () => window.clearTimeout(timer);
  }, []);

  const shown = (scans ?? []).filter((s) => matches(s, filter));

  return (
    <div className="stack">
      <h1>Scan history</h1>
      <ErrorBox error={error} />
      <div className="segmented" role="tablist">
        {FILTERS.map((f) => (
          <button key={f} role="tab" aria-selected={filter === f} onClick={() => setFilter(f)}>{f}</button>
        ))}
      </div>

      {scans === null ? (
        <p className="muted">Loading…</p>
      ) : shown.length === 0 ? (
        <div className="card empty"><p>No scans here yet.</p><Link to="/">Start a scan</Link></div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Started</th><th>Target</th><th>Status</th>
                <th className="num">Crit</th><th className="num">High</th><th className="num">Med</th>
                <th className="num">Low</th><th className="num">Probes</th><th className="num">Duration</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((s) => (
                <tr key={s.id}>
                  <td><Link to={`/scans/${s.id}`}>{formatDate(s.started_at)}</Link><div className="mono muted">{s.id}</div></td>
                  <td>{s.target_name}</td>
                  <td><StatusPill status={s.job_status && ACTIVE.has(s.job_status) ? s.job_status : s.status} /></td>
                  <td className={`num ${s.severity.CRITICAL ? "sev-text-critical" : "muted"}`}>{s.severity.CRITICAL || "—"}</td>
                  <td className={`num ${s.severity.HIGH ? "sev-text-high" : "muted"}`}>{s.severity.HIGH || "—"}</td>
                  <td className="num muted">{s.severity.MEDIUM || "—"}</td>
                  <td className="num muted">{s.severity.LOW || "—"}</td>
                  <td className="num">{s.tool_calls || "—"}</td>
                  <td className="num">{formatSeconds(s.elapsed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
