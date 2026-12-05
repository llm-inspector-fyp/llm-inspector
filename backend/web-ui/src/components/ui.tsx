// Small shared building blocks: status and severity pills, error box, time formatting.

const STATUS_CLASS: Record<string, string> = {
  completed: "ok", succeeded: "ok",
  running: "info", queued: "info",
  partial: "warn", interrupted: "warn", cancelled: "muted",
  failed: "bad",
  // per-probe results
  vulnerable: "bad", passed: "ok", error: "warn", not_tested: "warn", not_run: "muted",
};

export function StatusPill({ status }: { status: string }) {
  return <span className={`pill pill-${STATUS_CLASS[status] ?? "muted"}`}>{status}</span>;
}

export function SeverityPill({ severity }: { severity?: string | null }) {
  const sev = (severity ?? "INFO").toUpperCase();
  return <span className={`pill sev-${sev.toLowerCase()}`}>{sev}</span>;
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="error" role="alert">{error}</div> : null;
}

export function formatDate(iso?: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatSeconds(s: number): string {
  if (!s) return "—";
  return s < 60 ? `${Math.round(s)}s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}
