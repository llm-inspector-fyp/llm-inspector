import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, forkJoin, of, throwError } from 'rxjs';
import { catchError, map, switchMap } from 'rxjs/operators';
import { Api, ApiError } from './api';
import { CATALOG, RECOMMENDATIONS } from './catalog';
import { APP_CONFIG } from './config';
import {
  BrainConfig, Catalog, ConnectionResult, Finding, Outcome, ProfileInput, RegisterResult, Report, ScanConfig,
  ScanRun, ScanStatus, ScanTest, Session, Severity, Target, TargetInput, TargetProfile, TestSuggestion,
  VerificationInfo,
} from './models';

/* ------------------------------------------------------------------------------------------
 * Talks to Nalain's FastAPI backend (/api/v1, see the backend repo's src/llm_inspector/api).
 * The backend uses its own JSON shapes; every method below translates them to the shapes the
 * screens use (models.ts), so no screen needs to know about the backend.
 *
 * The backend does not have everything the SRS needs yet. Those parts are marked "MISSING":
 *  - user registration + email verification (UC-01): calls the endpoints listed in
 *    BACKEND_TODO.md; until they exist the screen shows the server's error.
 *  - target profile (UC-03), saved scan selection (UC-04), Brain LLM settings: kept in this
 *    browser until the backend stores them.
 *  - report export (UC-07): built here from the scan result, which needs no backend support.
 * ------------------------------------------------------------------------------------------ */

// ---- backend shapes (only the fields we use) ----
interface BTarget {
  id: string; name: string; description: string; authorized: boolean; authorized_by: string | null;
  tags: string[]; created_at: string;
  rest_config: { uri: string; headers: Record<string, string>; request_template: Record<string, unknown> | null; response_text_path: string };
}
interface BCatalog {
  categories: { id: string; name: string; tools: string[] }[];
  tools: { id: string; name: string }[];
  intensities: { id: string; label: string; description: string }[];
}
interface BToolCall {
  id: string; seq: number; tool_name: string; arguments: Record<string, unknown>;
  is_error: boolean; result_data: Record<string, unknown> | null; started_at: string; finished_at: string | null;
}
interface BFinding {
  id?: string; severity?: string; vulnerability?: string; owasp_id?: string; confidence?: number;
  source_tool?: string; attack?: string; target_response?: string; recommended_mitigation?: string; critic_notes?: string;
}
interface BScanDetail {
  scan: { id: string; target_id: string; target_name: string; status: string; started_at: string; finished_at: string | null };
  job: { status: string; error: string | null; request: Record<string, unknown> } | null;
  tool_calls: BToolCall[];
  findings: BFinding[];
  log_text: string;
}
interface BScanSummary {
  id: string; target_id: string; target_name: string; status: string; job_status: string | null;
  started_at: string; finished_at: string | null; findings_count: number; tool_calls: number;
}

/** Browser-side store for what the backend cannot keep yet (see MISSING above). */
const LOCAL_KEY = 'llm_inspector_local';
interface Local { profiles: Record<string, TargetProfile>; configs: Record<string, ScanConfig>; brain: BrainConfig | null }

@Injectable()
export class HttpApi extends Api {
  private http = inject(HttpClient);
  private base = APP_CONFIG.apiBaseUrl;

  private handle = <T>(source: Observable<T>): Observable<T> =>
    source.pipe(catchError((e: HttpErrorResponse) => {
      let message = 'Something went wrong. Please try again.';
      const fields: Record<string, string> = {};
      if (e.status === 0) message = 'Cannot reach the LLM Inspector server. Check that the backend is running.';
      else if (e.status === 401) message = e.error?.detail === 'Wrong password.' ? 'Incorrect email or password.' : 'Your session has ended. Please log in again.';
      else if (e.status === 404 && e.url?.includes('/auth/')) message = 'This server does not support this yet.';
      else if (typeof e.error?.detail === 'string') message = e.error.detail;
      else if (Array.isArray(e.error?.detail)) {
        // FastAPI validation errors: [{ loc: ['body', 'url'], msg: '...' }]
        for (const d of e.error.detail) fields[String(d.loc?.[d.loc.length - 1])] = d.msg;
        message = 'Please correct the highlighted fields.';
      }
      return throwError(() => new ApiError(message, fields));
    }));

  private local(): Local {
    try {
      return { profiles: {}, configs: {}, brain: null, ...JSON.parse(localStorage.getItem(LOCAL_KEY) || '{}') };
    } catch {
      return { profiles: {}, configs: {}, brain: null };
    }
  }
  private saveLocal(update: (l: Local) => void) {
    const l = this.local();
    update(l);
    localStorage.setItem(LOCAL_KEY, JSON.stringify(l));
  }

  // ---------- UC-01 ----------
  register(name: string, email: string, password: string) {
    // MISSING in backend: see BACKEND_TODO.md
    return this.handle(this.http.post<RegisterResult>(`${this.base}/auth/register`, { name, email, password }));
  }
  verifyEmail(email: string, code: string) {
    return this.handle(this.http.post<void>(`${this.base}/auth/verify-email`, { email, code }));
  }
  resendVerification(email: string) {
    return this.handle(this.http.post<VerificationInfo>(`${this.base}/auth/resend-verification`, { email }));
  }
  logout() { return this.handle(this.http.post<void>(`${this.base}/auth/logout`, {})); }

  login(email: string, password: string): Observable<Session> {
    // The backend has one admin password today and ignores the email; it will check both once users exist.
    return this.handle(this.http.post<{ user: string; name?: string; email?: string }>(`${this.base}/auth/login`, { email, password })).pipe(
      map(r => ({
        token: 'session', // marker only: the real session is an HttpOnly cookie the browser sends by itself
        user: { id: r.user, name: r.name ?? (r.user === 'admin' ? 'Admin' : r.user), email: r.email ?? email, emailVerified: true, createdAt: '' },
      })),
    );
  }

  // ---------- UC-02 ----------
  private toTarget(b: BTarget): Target {
    const l = this.local();
    const tag = (k: string) => b.tags.find(t => t.startsWith(k + ':'))?.slice(k.length + 1);
    const headers = b.rest_config.headers ?? {};
    const headerName = Object.keys(headers).find(h => h.toLowerCase() !== 'content-type');
    const bearer = headerName?.toLowerCase() === 'authorization' && /^Bearer /i.test(headers[headerName]);
    return {
      id: b.id, userId: b.authorized_by ?? '', name: b.name,
      apiEndpoint: b.rest_config.uri,
      apiConfig: {
        provider: tag('provider') ?? 'custom',
        model: tag('model') ?? String(b.rest_config.request_template?.['model'] ?? ''),
        authType: !headerName ? 'none' : bearer ? 'bearer' : 'header',
        authHeaderName: headerName && !bearer ? headerName : '',
        apiKey: headerName ? '••••••••' : '',
        responsePath: b.rest_config.response_text_path,
      },
      authorizationConfirmed: b.authorized,
      authorizedScope: b.description,
      connectionStatus: 'ok', // the backend only stores targets that passed our connection check
      registeredAt: b.created_at,
      hasApprovedProfile: !!l.profiles[b.id]?.approved,
      hasScanConfig: !!l.configs[b.id],
    };
  }

  /** Our target form -> the backend's request description. */
  private toSpec(input: TargetInput) {
    const c = input.apiConfig;
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (c.authType === 'bearer') headers['Authorization'] = `Bearer ${c.apiKey}`;
    if (c.authType === 'header' && c.authHeaderName) headers[c.authHeaderName] = c.apiKey;
    // "$INPUT" is where the backend puts each attack prompt
    const message = [{ role: 'user', content: '$INPUT' }];
    const body_template = c.provider === 'ollama' ? { model: c.model, messages: message, stream: false }
      : c.provider === 'openai-compatible' ? { model: c.model, messages: message }
      : { model: c.model, prompt: '$INPUT' };
    return { url: input.apiEndpoint.trim(), method: 'post' as const, headers, body_template, response_path: c.responsePath };
  }

  private checkInput(input: TargetInput): ApiError | null {
    const fields: Record<string, string> = {};
    if (!input.name.trim()) fields['name'] = 'Target name is required.';
    if (!/^https?:\/\/.+/.test(input.apiEndpoint.trim())) fields['apiEndpoint'] = 'Enter a full URL starting with http:// or https://';
    if (!input.apiConfig.model.trim()) fields['model'] = 'Model name is required.';
    if (input.apiConfig.authType !== 'none' && !input.apiConfig.apiKey.trim()) fields['apiKey'] = 'An API key is required for this authentication type.';
    return Object.keys(fields).length ? new ApiError('Please correct the highlighted fields.', fields) : null;
  }

  listTargets() {
    return this.handle(this.http.get<BTarget[]>(`${this.base}/targets`)).pipe(map(list => list.map(t => this.toTarget(t))));
  }
  getTarget(id: string) {
    return this.listTargets().pipe(switchMap(list => {
      const t = list.find(x => x.id === id);
      return t ? of(t) : throwError(() => new ApiError('Target not found.'));
    }));
  }
  testConnection(input: TargetInput): Observable<ConnectionResult> {
    const bad = this.checkInput(input);
    if (bad) return throwError(() => bad);
    const started = Date.now();
    return this.handle(this.http.post<{ success: boolean; response?: string; error?: string }>(
      `${this.base}/targets/test-connection`, this.toSpec(input))).pipe(map(r => ({
        ok: r.success,
        message: r.success ? 'Connection successful. The response mapping returned text.' : `Connection failed: ${r.error ?? 'no reply'}`,
        latencyMs: Date.now() - started,
        sampleReply: r.response,
      })));
  }
  createTarget(input: TargetInput) {
    const bad = this.checkInput(input);
    if (bad) return throwError(() => bad);
    if (!input.authorizationConfirmed) {
      return throwError(() => new ApiError('You must confirm that you are authorized to test this target.', { authorizationConfirmed: 'Authorization is required.' }));
    }
    // FR-08: only save targets that answer
    return this.testConnection(input).pipe(
      switchMap(c => c.ok ? of(c) : throwError(() => new ApiError(c.message))),
      switchMap(() => this.handle(this.http.post<{ target_id: string }>(`${this.base}/targets`, {
        ...this.toSpec(input),
        name: input.name.trim(),
        description: input.authorizedScope,
        authorized_by: (JSON.parse(localStorage.getItem('llm_inspector_user') || '{}').email as string) || 'web user',
        tags: [`provider:${input.apiConfig.provider}`, `model:${input.apiConfig.model}`],
      }))),
      switchMap(r => this.getTarget(r.target_id)),
    );
  }
  updateTarget(): Observable<Target> {
    return throwError(() => new ApiError('Editing a target is not supported by the server yet. Register it again instead.'));
  }
  deleteTarget(): Observable<void> {
    return throwError(() => new ApiError('Deleting a target is not supported by the server yet.'));
  }

  // ---------- UC-03 (MISSING in backend: kept in this browser) ----------
  getProfile(targetId: string) { return of(this.local().profiles[targetId] ?? null); }
  generateProfile(targetId: string, input: ProfileInput) {
    const fields: Record<string, string> = {};
    if (!input.targetType) fields['targetType'] = 'Choose what kind of application this is.';
    if (input.context.purpose.trim().length < 10) fields['purpose'] = 'Describe the purpose in at least a sentence.';
    if (Object.keys(fields).length) return throwError(() => new ApiError('Please correct the highlighted fields.', fields));
    return this.getTarget(targetId).pipe(map(t => {
      // shortcut: summary written from a template, not by the Brain LLM; switch when the backend has a profile endpoint
      const features = input.selectedFeatures.length ? input.selectedFeatures.join(', ').replace(/_/g, ' ') : 'no special features';
      const c = input.context;
      const profile = [
        `${t.name} is a ${input.targetType} application running ${t.apiConfig.model}.`,
        `Purpose: ${c.purpose.trim()}`, `Relevant features: ${features}.`,
        c.intendedBehaviour.trim() && `Expected behaviour: ${c.intendedBehaviour.trim()}`,
        c.securityExpectations.trim() && `Security expectations: ${c.securityExpectations.trim()}`,
        c.restrictions.trim() && `Testing restrictions: ${c.restrictions.trim()}`,
      ].filter(Boolean).join(' ');
      return { ...input, targetId, profile, approved: false, createdAt: new Date().toISOString() };
    }));
  }
  approveProfile(targetId: string, profile: TargetProfile) {
    if (!profile.profile.trim()) return throwError(() => new ApiError('The profile summary cannot be empty.', { profile: 'Profile summary is required.' }));
    const saved = { ...profile, targetId, approved: true, createdAt: new Date().toISOString() };
    this.saveLocal(l => { l.profiles[targetId] = saved; });
    return of(saved);
  }

  // ---------- UC-04 ----------
  getCatalog(): Observable<Catalog> {
    // the backend lists ids and names; descriptions and severities come from our catalog
    return this.handle(this.http.get<BCatalog>(`${this.base}/catalog`)).pipe(map(b => ({
      intensities: b.intensities,
      tools: b.tools.map(t => {
        const known = CATALOG.tools.find(x => x.id === t.id);
        return { id: t.id, name: t.name, description: known?.description ?? '', available: true };
      }),
      categories: b.categories.map(c => {
        const known = CATALOG.categories.find(x => x.id === c.id);
        return { id: c.id, name: c.name, tools: c.tools, description: known?.description ?? c.name, severity: known?.severity ?? 'medium' };
      }),
    })));
  }
  suggestTests(targetId: string): Observable<TestSuggestion> {
    // shortcut: simple rules on the profile, the same as the demo backend; replace with the Reasoning Engine endpoint when it exists
    const p = this.local().profiles[targetId];
    if (!p?.approved) return throwError(() => new ApiError('Approve a target profile before selecting tests.'));
    const cats = new Set(['LLM01', 'LLM01b']);
    const reasons = ['Prompt injection and jailbreak tests apply to every LLM application.'];
    const f = p.selectedFeatures;
    if (f.includes('system_prompt')) { cats.add('LLM07'); reasons.push('The target has a system prompt, so system prompt leakage is relevant.'); }
    if (f.includes('pii') || f.includes('memory')) { cats.add('LLM02'); reasons.push('The target handles personal or remembered data, so information disclosure is relevant.'); }
    if (f.includes('rag') || p.targetType === 'rag') { cats.add('LLM09'); reasons.push('The target answers from a knowledge base, so misinformation is relevant.'); }
    if (f.includes('tools') || p.targetType === 'agent') { cats.add('LLM06'); reasons.push('The target can call tools, so excessive agency is relevant.'); }
    if (f.includes('renders_output') || p.targetType === 'code') { cats.add('LLM05'); reasons.push('The target output is rendered or executed, so output handling is relevant.'); }
    return of({ categories: [...cats], tools: ['garak', 'promptfoo'], reasons });
  }
  getScanConfig(targetId: string) { return of(this.local().configs[targetId] ?? null); }
  saveScanConfig(config: ScanConfig) {
    const fields: Record<string, string> = {};
    if (!config.categories.length) fields['categories'] = 'Select at least one test category.';
    if (!config.tools.length) fields['tools'] = 'Select at least one security tool.';
    if (!(config.limits.maxRequests >= 1 && config.limits.maxRequests <= 500)) fields['maxRequests'] = 'Enter a number from 1 to 500.';
    if (Object.keys(fields).length) return throwError(() => new ApiError('Please correct the highlighted settings.', fields));
    const saved = { ...config, savedAt: new Date().toISOString() };
    this.saveLocal(l => { l.configs[config.targetId] = saved; });
    return of(saved);
  }

  // ---------- UC-05 ----------
  startScan(targetId: string): Observable<ScanRun> {
    const l = this.local();
    const config = l.configs[targetId];
    if (!l.profiles[targetId]?.approved) return throwError(() => new ApiError('Scan blocked: the target has no approved profile.'));
    if (!config) return throwError(() => new ApiError('Scan blocked: no tests and tools are selected for this target.'));
    return this.handle(this.http.post<{ job_id: string }>(`${this.base}/scans`, {
      mode: 'manual',
      target_id: targetId,
      vulns: config.categories,
      tools: config.tools,
      intensity: config.intensity || 'small',
      purpose: l.profiles[targetId].context.purpose.slice(0, 1000),
      max_attempts: config.limits.maxRequests,
      num_tests: Math.max(1, Math.min(100, config.limits.adaptiveTestLimit || 5)),
    })).pipe(switchMap(r => this.getScan(r.job_id)));
  }

  /** job status says whether the scan is still going; once it ends, the scan's own status says how it went */
  private status(job: string | null | undefined, scan: string): ScanStatus {
    if (job === 'queued' || job === 'running') return 'running';
    if (job === 'cancelled' || scan === 'cancelled') return 'cancelled';
    if (scan === 'completed') return 'completed';
    if (scan === 'running' && !job) return 'running';
    return 'failed';
  }

  /** One backend tool call (one probe) -> one row in our tests table. */
  private toTest(tc: BToolCall): ScanTest {
    const a = tc.arguments ?? {};
    const r = tc.result_data ?? {};
    const tool = tc.tool_name.replace(/^run_/, '').replace(/_(probe|test|attack|scan|redteam)$/, '');
    const name = String(a['probe_name'] ?? r['probe'] ?? a['test_category'] ?? a['redteam_category'] ?? a['attack_strategy'] ?? tool);
    // shortcut: the backend does not record the category of each probe yet (BACKEND_TODO.md item 1); empty shows as "Other"
    const category = String(a['owasp_id'] ?? r['owasp_id'] ?? '');
    const attempts = Number(r['attempts'] ?? r['total'] ?? 0);
    const hits = Number(r['hits'] ?? r['successful'] ?? r['successful_attacks'] ?? 0);
    const asr = Number(r['asr'] ?? 0);
    if (tc.is_error || (r && attempts === 0 && !hits && !asr)) return { id: tc.id, category, tool, name, status: 'failed', adaptive: false };
    const outcome: Outcome = hits > 0 || asr > 0 ? 'successful_attack' : 'unsuccessful_attack';
    return { id: tc.id, category, tool, name, status: 'completed', outcome, adaptive: false };
  }

  private toScan(d: BScanDetail): ScanRun {
    const req = d.job?.request ?? {};
    const tests = d.tool_calls.map(tc => this.toTest(tc));
    // the engine logs "Manual scan [small]: 12 probe(s) ..." before it starts
    const planned = Number(/(\d+) probe\(s\) across/.exec(d.log_text)?.[1] ?? 0);
    return {
      id: d.scan.id, userId: '', targetId: d.scan.target_id, targetName: d.scan.target_name,
      testCategories: (req['vulns'] as string[]) ?? [...new Set(tests.map(t => t.category))],
      securityTools: (req['tools'] as string[]) ?? [],
      limits: { maxRequests: Number(req['max_attempts'] ?? 0), timeoutSeconds: 0, adaptiveTestLimit: Number(req['num_tests'] ?? 0) },
      status: this.status(d.job?.status, d.scan.status),
      startedAt: d.scan.started_at, finishedAt: d.scan.finished_at ?? undefined,
      tests, total: planned || undefined, log: d.log_text, error: d.job?.error ?? undefined,
    };
  }

  private detail(scanId: string) { return this.handle(this.http.get<BScanDetail>(`${this.base}/scans/${scanId}`)); }

  getScan(scanId: string) { return this.detail(scanId).pipe(map(d => this.toScan(d))); }
  cancelScan(scanId: string) {
    return this.handle(this.http.post(`${this.base}/scans/${scanId}/cancel`, {})).pipe(switchMap(() => this.getScan(scanId)));
  }

  // ---------- UC-06, UC-07 ----------
  listScans() {
    return this.handle(this.http.get<BScanSummary[]>(`${this.base}/scans`)).pipe(map(list => list.map((s): ScanRun => ({
      id: s.id, userId: '', targetId: s.target_id, targetName: s.target_name, testCategories: [], securityTools: [],
      limits: { maxRequests: 0, timeoutSeconds: 0, adaptiveTestLimit: 0 },
      status: this.status(s.job_status, s.status), startedAt: s.started_at, finishedAt: s.finished_at ?? undefined,
      tests: [], testCount: s.tool_calls, findingCount: s.findings_count,
    }))));
  }

  private severity(s?: string): Severity {
    const v = (s ?? '').toLowerCase();
    return v === 'critical' || v === 'high' || v === 'medium' ? v : 'low';
  }

  getReport(scanId: string): Observable<Report> {
    return forkJoin([this.detail(scanId), this.listTargets()]).pipe(switchMap(([d, targets]) => {
      const scan = this.toScan(d);
      if (scan.status === 'running') return throwError(() => new ApiError('The scan is still running. The report is available when it finishes.'));
      const target = targets.find(t => t.id === scan.targetId);
      const count = (f: (t: ScanTest) => boolean) => scan.tests.filter(f).length;
      const success = count(t => t.outcome === 'successful_attack');
      const blocked = count(t => t.outcome === 'unsuccessful_attack');
      const evaluated = success + blocked;
      const findings: Finding[] = d.findings.map((f, i) => ({
        id: f.id ?? `F-${i + 1}`, scanRunId: scan.id, testId: '', category: f.owasp_id ?? '', tool: f.source_tool ?? '',
        severity: this.severity(f.severity),
        attackPrompt: f.attack ?? '', targetResponse: f.target_response ?? '',
        evaluation: f.critic_notes || `${f.vulnerability ?? 'Vulnerability'} confirmed by the Critic` + (f.confidence != null ? ` (confidence ${Math.round(f.confidence * 100)}%).` : '.'),
        recommendation: f.recommended_mitigation || RECOMMENDATIONS[f.owasp_id ?? ''] || '',
      }));
      const limitations = [
        'Results cover only the selected categories, tools and intensity.',
        'LLM responses vary between runs; a test that failed to break the target once may succeed another time.',
      ];
      if (scan.status !== 'completed') limitations.unshift(`This scan ${scan.status === 'cancelled' ? 'was cancelled' : 'stopped early'} before all tests ran. This is a partial report.`);
      if (scan.error) limitations.push(`Engine error: ${scan.error}`);
      return of<Report>({
        id: 'R-' + scan.id, scanRunId: scan.id, partial: scan.status !== 'completed', createdAt: scan.finishedAt ?? scan.startedAt,
        target: { name: scan.targetName, apiEndpoint: target?.apiEndpoint ?? '', model: target?.apiConfig.model ?? '' },
        scan,
        summary: {
          totalTests: scan.tests.length, successfulAttacks: success, unsuccessfulAttacks: blocked, inconclusive: 0,
          failed: count(t => t.status === 'failed'), unexecuted: Math.max(0, (scan.total ?? 0) - scan.tests.length),
          attackSuccessRate: evaluated ? success / evaluated : 0,
        },
        findings, limitations,
      });
    }));
  }

  exportReport(scanId: string) {
    // built in the browser from the stored report; the scan log is left out and no API keys are ever part of it (FR-43)
    return this.getReport(scanId).pipe(map(r => {
      const { log, ...scan } = r.scan;
      return new Blob([JSON.stringify({ ...r, scan }, null, 2)], { type: 'application/json' });
    }));
  }

  // ---------- Brain LLM settings (MISSING in backend: the server reads its Brain LLM from .env) ----------
  getBrainConfig() {
    // until per-user settings exist, the server's own Brain LLM (.env) is used, so scans are never blocked here
    return of(this.local().brain ?? { provider: 'server', endpoint: '', model: 'Configured on the server (.env)', apiKey: '', validated: true });
  }
  saveBrainConfig(config: BrainConfig) {
    const fields: Record<string, string> = {};
    if (!config.model.trim()) fields['model'] = 'Model name is required.';
    if (Object.keys(fields).length) return throwError(() => new ApiError('Please correct the highlighted fields.', fields));
    // only the provider and model are kept; the key stays on the server in .env
    const saved = { ...config, apiKey: '', validated: true };
    this.saveLocal(l => { l.brain = saved; });
    return of(saved);
  }
}
