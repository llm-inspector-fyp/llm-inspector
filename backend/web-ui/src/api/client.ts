// Typed client for the LLM Inspector API. All types come from schema.d.ts,
// which is generated from the backend's OpenAPI schema (npm run gen:api).
import type { components } from "./schema";

type S = components["schemas"];
export type Catalog = S["Catalog"];
export type Target = S["Target"];
export type ScanSummary = S["ScanSummary"];
export type ScanDetail = S["ScanDetail"];
export type Finding = S["Finding"];
export type ToolCall = S["ToolCall"];
export type ScanEvent = S["ScanEvent"];
export type ScanRequest = S["ScanRequest"];
export type TargetRegister = S["TargetRegister"];
export type TargetSpec = S["TargetSpec"];
export type ConnectionResult = S["ConnectionResult"];

const BASE = "/api/v1";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

/** Turn FastAPI's error body (string or validation list) into one readable line. */
function errorText(body: unknown, fallback: string): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((d: { loc?: unknown[]; msg?: string }) => `${(d.loc ?? []).slice(1).join(".")}: ${d.msg}`)
      .join("; ");
  }
  return fallback;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const resp = await fetch(BASE + path, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const data: unknown = await resp.json().catch(() => null);
  if (!resp.ok) {
    if (resp.status === 401 && path !== "/auth/login") window.dispatchEvent(new Event("auth:required"));
    throw new ApiError(resp.status, errorText(data, `${resp.status} ${resp.statusText}`));
  }
  return data as T;
}

export const api = {
  login: (password: string) => request<S["User"]>("POST", "/auth/login", { password }),
  logout: () => request<S["Ok"]>("POST", "/auth/logout"),
  me: () => request<S["User"]>("GET", "/auth/me"),

  catalog: () => request<Catalog>("GET", "/catalog"),
  targets: () => request<Target[]>("GET", "/targets"),
  registerTarget: (body: TargetRegister) => request<S["TargetCreated"]>("POST", "/targets", body),
  testConnection: (body: TargetSpec) => request<ConnectionResult>("POST", "/targets/test-connection", body),
  ollamaModels: (url: string) =>
    request<S["OllamaModels"]>("GET", `/ollama/models?url=${encodeURIComponent(url)}`),

  scans: () => request<ScanSummary[]>("GET", "/scans"),
  scan: (id: string) => request<ScanDetail>("GET", `/scans/${encodeURIComponent(id)}`),
  startScan: (body: ScanRequest) => request<S["JobCreated"]>("POST", "/scans", body),
  cancelScan: (id: string) => request<S["Ok"]>("POST", `/scans/${encodeURIComponent(id)}/cancel`),
  retryScan: (id: string) => request<S["JobCreated"]>("POST", `/scans/${encodeURIComponent(id)}/retry`),
  eventsUrl: (id: string, after = 0) => `${BASE}/scans/${encodeURIComponent(id)}/events?after=${after}`,
};

export const ACTIVE = new Set(["queued", "running"]);
export const RETRYABLE = new Set(["failed", "cancelled", "interrupted"]);
