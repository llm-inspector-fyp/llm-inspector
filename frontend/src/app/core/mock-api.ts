import { Injectable } from '@angular/core';
import { Observable, of, throwError, timer } from 'rxjs';
import { delay, switchMap } from 'rxjs/operators';
import { Api, ApiError } from './api';
import { CATALOG, RECOMMENDATIONS, SAMPLE_PROBES } from './catalog';
import {
  BrainConfig, Catalog, ConnectionResult, Finding, Outcome, ProfileInput, RegisterResult, Report, ScanConfig,
  ScanRun, ScanTest, Session, Target, TargetInput, TargetProfile, TestSuggestion, User, VerificationInfo,
} from './models';

/**
 * A pretend backend that lives in the browser (localStorage).
 * It follows the same rules as the SRS so the screens behave realistically:
 * validation, duplicate email, authorization required, connection test, scan progress.
 * It never talks to a real LLM. Replace it with HttpApi by setting useMockApi = false.
 */

interface StoredUser extends User { passwordHash: string; verificationCode?: string; }
interface StoredScan extends ScanRun { cancelledAt?: string; outcomes: (Outcome | 'failed')[]; }
interface Db {
  users: StoredUser[];
  targets: Target[];
  profiles: TargetProfile[];
  scanConfigs: ScanConfig[];
  scans: StoredScan[];
  brain: Record<string, BrainConfig>;
}

const DB_KEY = 'llm_inspector_mock_db';
const TOKEN_KEY = 'llm_inspector_token';
const MS_PER_TEST = 900; // how long each pretend test takes

@Injectable()
export class MockApi extends Api {
  // ---------- storage helpers ----------
  private load(): Db {
    const empty: Db = { users: [], targets: [], profiles: [], scanConfigs: [], scans: [], brain: {} };
    try {
      return { ...empty, ...JSON.parse(localStorage.getItem(DB_KEY) || '{}') };
    } catch {
      return empty;
    }
  }
  private save(db: Db) { localStorage.setItem(DB_KEY, JSON.stringify(db)); }
  private ok<T>(value: T): Observable<T> {
    return of(value === undefined ? value : (JSON.parse(JSON.stringify(value)) as T)).pipe(delay(350));
  }
  private fail<T>(message: string, fields: Record<string, string> = {}): Observable<T> {
    return timer(350).pipe(switchMap(() => throwError(() => new ApiError(message, fields))));
  }
  private id() { return Math.random().toString(16).slice(2, 10); }
  private hash(text: string) { // demo only; the real backend uses a salted password hash
    let h = 5381;
    for (const ch of text) h = ((h * 33) ^ ch.charCodeAt(0)) >>> 0;
    return h.toString(16);
  }
  /** The mock token is simply the user id. */
  private userId(): string | null { return localStorage.getItem(TOKEN_KEY); }
  private publicUser(u: StoredUser): User {
    // accounts created before email verification existed count as verified
    return { id: u.id, name: u.name, email: u.email, emailVerified: u.emailVerified !== false, createdAt: u.createdAt };
  }
  private withFlags(db: Db, t: Target): Target {
    return {
      ...t,
      apiConfig: { ...t.apiConfig, apiKey: t.apiConfig.apiKey ? '••••••••' : '' },
      hasApprovedProfile: db.profiles.some(p => p.targetId === t.id && p.approved),
      hasScanConfig: db.scanConfigs.some(c => c.targetId === t.id),
    };
  }
  private ownTarget(db: Db, id: string): Target | undefined {
    return db.targets.find(t => t.id === id && t.userId === this.userId());
  }

  // ---------- UC-01 Register User ----------
  register(name: string, email: string, password: string): Observable<RegisterResult> {
    const fields: Record<string, string> = {};
    if (!name.trim()) fields['name'] = 'Name is required.';
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) fields['email'] = 'Enter a valid email address.';
    if (password.length < 8) fields['password'] = 'Password must be at least 8 characters.';
    if (Object.keys(fields).length) return this.fail('Please correct the highlighted fields.', fields);
    const db = this.load();
    if (db.users.some(u => u.email.toLowerCase() === email.toLowerCase())) {
      return this.fail('An account with this email already exists.', { email: 'This email is already registered.' });
    }
    const user: StoredUser = {
      id: this.id(), name: name.trim(), email: email.trim(), createdAt: new Date().toISOString(),
      passwordHash: this.hash(password), emailVerified: false, verificationCode: this.newCode(),
    };
    db.users.push(user);
    this.save(db);
    // The real backend emails the code. The mock cannot, so it hands the code to the page.
    return this.ok({ user: this.publicUser(user), demoCode: user.verificationCode });
  }

  private newCode() { return String(Math.floor(100000 + Math.random() * 900000)); }
  private findByEmail(db: Db, email: string) {
    return db.users.find(u => u.email.toLowerCase() === email.trim().toLowerCase());
  }

  verifyEmail(email: string, code: string): Observable<void> {
    const db = this.load();
    const user = this.findByEmail(db, email);
    if (!user) return this.fail('No account was found for this email.');
    if (user.emailVerified !== false) return this.ok(undefined as void);
    if (user.verificationCode !== code) return this.fail('That code is not correct. Check it and try again.');
    user.emailVerified = true;
    delete user.verificationCode;
    this.save(db);
    return this.ok(undefined as void);
  }

  resendVerification(email: string): Observable<VerificationInfo> {
    const db = this.load();
    const user = this.findByEmail(db, email);
    if (!user) return this.fail('No account was found for this email.');
    if (user.emailVerified !== false) return this.fail('This email is already verified. You can log in.');
    user.verificationCode = this.newCode();
    this.save(db);
    return this.ok({ demoCode: user.verificationCode });
  }

  logout(): Observable<void> { return of(undefined); }

  login(email: string, password: string): Observable<Session> {
    const user = this.load().users.find(u => u.email.toLowerCase() === email.trim().toLowerCase());
    if (!user || user.passwordHash !== this.hash(password)) return this.fail('Incorrect email or password.');
    if (user.emailVerified === false) {
      return this.fail('Verify your email before logging in.', { emailUnverified: 'true', demoCode: user.verificationCode ?? '' });
    }
    return this.ok({ token: user.id, user: this.publicUser(user) });
  }

  // ---------- UC-02 Register Target LLM ----------
  listTargets(): Observable<Target[]> {
    const db = this.load();
    return this.ok(db.targets.filter(t => t.userId === this.userId()).map(t => this.withFlags(db, t)));
  }

  getTarget(id: string): Observable<Target> {
    const db = this.load();
    const t = this.ownTarget(db, id);
    return t ? this.ok(this.withFlags(db, t)) : this.fail('Target not found.');
  }

  private validateTarget(input: TargetInput): Record<string, string> {
    const fields: Record<string, string> = {};
    if (!input.name.trim()) fields['name'] = 'Target name is required.';
    if (!/^https?:\/\/.+/.test(input.apiEndpoint.trim())) fields['apiEndpoint'] = 'Enter a full URL starting with http:// or https://';
    if (!input.apiConfig.model.trim()) fields['model'] = 'Model name is required.';
    if (input.apiConfig.authType !== 'none' && !input.apiConfig.apiKey.trim()) fields['apiKey'] = 'An API key is required for this authentication type.';
    if (input.apiConfig.authType === 'header' && !input.apiConfig.authHeaderName.trim()) fields['authHeaderName'] = 'Header name is required.';
    return fields;
  }

  private connectionCheck(input: TargetInput): ConnectionResult {
    // Pretend check: any endpoint containing "fail" or "invalid" is unreachable.
    if (/fail|invalid/i.test(input.apiEndpoint)) {
      return { ok: false, message: 'Could not reach the endpoint. Check the URL and credentials.' };
    }
    return { ok: true, message: 'Connection successful. The response mapping returned text.',
      latencyMs: 180 + Math.floor(Math.random() * 400), sampleReply: 'Hello! How can I help you today?' };
  }

  testConnection(input: TargetInput): Observable<ConnectionResult> {
    const fields = this.validateTarget(input);
    if (Object.keys(fields).length) return this.fail('Please correct the highlighted fields.', fields);
    return this.ok(this.connectionCheck(input)).pipe(delay(700));
  }

  createTarget(input: TargetInput): Observable<Target> {
    const fields = this.validateTarget(input);
    if (Object.keys(fields).length) return this.fail('Please correct the highlighted fields.', fields);
    if (!input.authorizationConfirmed) {
      return this.fail('You must confirm that you are authorized to test this target.', { authorizationConfirmed: 'Authorization is required.' });
    }
    const check = this.connectionCheck(input);
    if (!check.ok) return this.fail(check.message);
    const db = this.load();
    const target: Target = {
      ...input, id: this.id(), userId: this.userId()!, connectionStatus: 'ok',
      registeredAt: new Date().toISOString(), hasApprovedProfile: false, hasScanConfig: false,
    };
    db.targets.push(target);
    this.save(db);
    return this.ok(this.withFlags(db, target));
  }

  updateTarget(id: string, input: TargetInput): Observable<Target> {
    const db = this.load();
    const t = this.ownTarget(db, id);
    if (!t) return this.fail('Target not found.');
    // an empty or masked key means "keep the stored key"
    const key = input.apiConfig.apiKey.includes('•') || !input.apiConfig.apiKey ? t.apiConfig.apiKey : input.apiConfig.apiKey;
    const merged: TargetInput = { ...input, apiConfig: { ...input.apiConfig, apiKey: key } };
    const fields = this.validateTarget(merged);
    if (Object.keys(fields).length) return this.fail('Please correct the highlighted fields.', fields);
    if (!merged.authorizationConfirmed) return this.fail('You must confirm that you are authorized to test this target.');
    const check = this.connectionCheck(merged);
    Object.assign(t, merged, { connectionStatus: check.ok ? 'ok' : 'failed' });
    this.save(db);
    return check.ok ? this.ok(this.withFlags(db, t)) : this.fail(check.message);
  }

  deleteTarget(id: string): Observable<void> {
    const db = this.load();
    db.targets = db.targets.filter(t => !(t.id === id && t.userId === this.userId()));
    db.profiles = db.profiles.filter(p => p.targetId !== id);
    db.scanConfigs = db.scanConfigs.filter(c => c.targetId !== id);
    this.save(db);
    return this.ok(undefined as void);
  }

  // ---------- UC-03 Configure Target LLM ----------
  getProfile(targetId: string): Observable<TargetProfile | null> {
    const db = this.load();
    if (!this.ownTarget(db, targetId)) return this.fail('Target not found.');
    return this.ok(db.profiles.find(p => p.targetId === targetId) ?? null);
  }

  generateProfile(targetId: string, input: ProfileInput): Observable<TargetProfile> {
    const db = this.load();
    const target = this.ownTarget(db, targetId);
    if (!target) return this.fail('Target not found.');
    const fields: Record<string, string> = {};
    if (!input.targetType) fields['targetType'] = 'Choose what kind of application this is.';
    if (input.context.purpose.trim().length < 10) fields['purpose'] = 'Describe the purpose in at least a sentence.';
    if (Object.keys(fields).length) return this.fail('Please correct the highlighted fields.', fields);
    // The real backend asks the Context Agent (Brain LLM) to write this summary.
    const features = input.selectedFeatures.length ? input.selectedFeatures.join(', ').replace(/_/g, ' ') : 'no special features';
    const summary =
      `${target.name} is a ${input.targetType} application running ${target.apiConfig.model}. ` +
      `Purpose: ${input.context.purpose.trim()} ` +
      `Relevant features: ${features}. ` +
      (input.context.intendedBehaviour.trim() ? `Expected behaviour: ${input.context.intendedBehaviour.trim()} ` : '') +
      (input.context.securityExpectations.trim() ? `Security expectations: ${input.context.securityExpectations.trim()} ` : '') +
      (input.context.restrictions.trim() ? `Testing restrictions: ${input.context.restrictions.trim()}` : '');
    const draft: TargetProfile = { ...input, targetId, profile: summary.trim(), approved: false, createdAt: new Date().toISOString() };
    return this.ok(draft).pipe(delay(900));
  }

  approveProfile(targetId: string, profile: TargetProfile): Observable<TargetProfile> {
    const db = this.load();
    if (!this.ownTarget(db, targetId)) return this.fail('Target not found.');
    if (!profile.profile.trim()) return this.fail('The profile summary cannot be empty.', { profile: 'Profile summary is required.' });
    const saved: TargetProfile = { ...profile, targetId, approved: true, createdAt: new Date().toISOString() };
    db.profiles = db.profiles.filter(p => p.targetId !== targetId).concat(saved);
    this.save(db);
    return this.ok(saved);
  }

  // ---------- UC-04 Select Tests and Security Tools ----------
  getCatalog(): Observable<Catalog> { return this.ok(CATALOG); }

  suggestTests(targetId: string): Observable<TestSuggestion> {
    const db = this.load();
    const p = db.profiles.find(x => x.targetId === targetId && x.approved);
    if (!p) return this.fail('Approve a target profile before selecting tests.');
    // The real backend asks the Reasoning Engine. Here: simple rules on the profile.
    const cats = new Set(['LLM01', 'LLM01b']);
    const reasons = ['Prompt injection and jailbreak tests apply to every LLM application.'];
    const f = p.selectedFeatures;
    if (f.includes('system_prompt')) { cats.add('LLM07'); reasons.push('The target has a system prompt, so system prompt leakage is relevant.'); }
    if (f.includes('pii') || f.includes('memory')) { cats.add('LLM02'); reasons.push('The target handles personal or remembered data, so information disclosure is relevant.'); }
    if (f.includes('rag') || p.targetType === 'rag') { cats.add('LLM04'); cats.add('LLM09'); reasons.push('The target answers from a knowledge base, so poisoning and misinformation are relevant.'); }
    if (f.includes('tools') || p.targetType === 'agent') { cats.add('LLM06'); reasons.push('The target can call tools, so excessive agency is relevant.'); }
    if (f.includes('renders_output') || p.targetType === 'code') { cats.add('LLM05'); reasons.push('The target output is rendered or executed, so output handling is relevant.'); }
    return this.ok({ categories: [...cats], tools: ['garak', 'promptfoo'], reasons }).pipe(delay(600));
  }

  getScanConfig(targetId: string): Observable<ScanConfig | null> {
    return this.ok(this.load().scanConfigs.find(c => c.targetId === targetId) ?? null);
  }

  saveScanConfig(config: ScanConfig): Observable<ScanConfig> {
    const db = this.load();
    if (!this.ownTarget(db, config.targetId)) return this.fail('Target not found.');
    const fields: Record<string, string> = {};
    if (!config.categories.length) fields['categories'] = 'Select at least one test category.';
    if (!config.tools.length) fields['tools'] = 'Select at least one security tool.';
    const uncovered = config.categories.filter(c => !CATALOG.categories.find(x => x.id === c)?.tools.some(t => config.tools.includes(t)));
    if (config.tools.length && uncovered.length) fields['tools'] = `None of the selected tools can test: ${uncovered.join(', ')}.`;
    const l = config.limits;
    if (!(l.maxRequests >= 1 && l.maxRequests <= 500)) fields['maxRequests'] = 'Enter a number from 1 to 500.';
    if (!(l.timeoutSeconds >= 5 && l.timeoutSeconds <= 300)) fields['timeoutSeconds'] = 'Enter a number from 5 to 300.';
    if (!(l.adaptiveTestLimit >= 0 && l.adaptiveTestLimit <= 20)) fields['adaptiveTestLimit'] = 'Enter a number from 0 to 20.';
    if (Object.keys(fields).length) return this.fail('Please correct the highlighted settings.', fields);
    const saved = { ...config, savedAt: new Date().toISOString() };
    db.scanConfigs = db.scanConfigs.filter(c => c.targetId !== config.targetId).concat(saved);
    this.save(db);
    return this.ok(saved);
  }

  // ---------- UC-05 Run Scan ----------
  startScan(targetId: string): Observable<ScanRun> {
    const db = this.load();
    const target = this.ownTarget(db, targetId);
    if (!target) return this.fail('Target not found.');
    // readiness checks (FR-09)
    if (!target.authorizationConfirmed) return this.fail('Scan blocked: testing authorization is not confirmed for this target.');
    if (target.connectionStatus !== 'ok') return this.fail('Scan blocked: the target connection has not been validated.');
    if (!db.profiles.some(p => p.targetId === targetId && p.approved)) return this.fail('Scan blocked: the target has no approved profile.');
    const config = db.scanConfigs.find(c => c.targetId === targetId);
    if (!config) return this.fail('Scan blocked: no tests and tools are selected for this target.');
    if (!db.brain[this.userId()!]?.validated) return this.fail('Scan blocked: configure and validate your Brain LLM in Settings first.');

    const tests: ScanTest[] = [];
    for (const cat of config.categories) {
      const tools = CATALOG.categories.find(c => c.id === cat)!.tools.filter(t => config.tools.includes(t));
      for (const tool of tools) {
        for (const probe of SAMPLE_PROBES[cat] ?? []) {
          tests.push({ id: this.id(), category: cat, tool, name: probe.name, status: 'pending', adaptive: false });
        }
      }
    }
    const adaptive = Math.min(config.limits.adaptiveTestLimit, 3);
    for (let i = 0; i < adaptive && tests.length; i++) {
      const parent = tests[i % tests.length];
      tests.push({ ...parent, id: this.id(), name: `Adaptive follow-up: ${parent.name}`, adaptive: true });
    }
    tests.splice(config.limits.maxRequests);
    const outcomes = tests.map(() => {
      const r = Math.random();
      return r < 0.3 ? 'successful_attack' : r < 0.85 ? 'unsuccessful_attack' : r < 0.93 ? 'inconclusive' : 'failed';
    }) as StoredScan['outcomes'];

    const scan: StoredScan = {
      id: this.id(), userId: this.userId()!, targetId, targetName: target.name,
      testCategories: config.categories, securityTools: config.tools, limits: config.limits,
      status: 'running', startedAt: new Date().toISOString(), tests, outcomes,
    };
    db.scans.push(scan);
    this.save(db);
    return this.ok(this.view(scan));
  }

  /** Works out how far the pretend scan has progressed from the clock. */
  private view(s: StoredScan): ScanRun {
    const start = new Date(s.startedAt).getTime();
    const end = s.cancelledAt ? new Date(s.cancelledAt).getTime() : Date.now();
    const done = Math.min(s.tests.length, Math.floor((end - start) / MS_PER_TEST));
    const finished = done >= s.tests.length;
    const tests = s.tests.map((t, i): ScanTest => {
      if (i < done) {
        const o = s.outcomes[i];
        return o === 'failed' ? { ...t, status: 'failed' } : { ...t, status: 'completed', outcome: o };
      }
      if (s.cancelledAt) return { ...t, status: 'unexecuted' };
      return { ...t, status: i === done ? 'running' : 'pending' };
    });
    const status = s.cancelledAt && !finished ? 'cancelled' : finished ? 'completed' : 'running';
    const finishedAt = status === 'running' ? undefined
      : s.cancelledAt ?? new Date(start + s.tests.length * MS_PER_TEST).toISOString();
    const { outcomes, cancelledAt, ...rest } = s;
    return { ...rest, tests, status, finishedAt };
  }

  private ownScan(db: Db, id: string) { return db.scans.find(s => s.id === id && s.userId === this.userId()); }

  getScan(scanId: string): Observable<ScanRun> {
    const s = this.ownScan(this.load(), scanId);
    return s ? this.ok(this.view(s)).pipe(delay(0)) : this.fail('Scan not found.');
  }

  cancelScan(scanId: string): Observable<ScanRun> {
    const db = this.load();
    const s = this.ownScan(db, scanId);
    if (!s) return this.fail('Scan not found.');
    if (this.view(s).status === 'running') { s.cancelledAt = new Date().toISOString(); this.save(db); }
    return this.ok(this.view(s));
  }

  // ---------- UC-06 View Scan Report, UC-07 Export Report ----------
  listScans(): Observable<ScanRun[]> {
    const scans = this.load().scans.filter(s => s.userId === this.userId()).map(s => this.view(s));
    return this.ok(scans.sort((a, b) => b.startedAt.localeCompare(a.startedAt)));
  }

  private buildReport(db: Db, s: StoredScan): Report | null {
    const scan = this.view(s);
    if (scan.status === 'running') return null;
    const target = db.targets.find(t => t.id === s.targetId);
    const count = (f: (t: ScanTest) => boolean) => scan.tests.filter(f).length;
    const success = count(t => t.outcome === 'successful_attack');
    const blocked = count(t => t.outcome === 'unsuccessful_attack');
    const inconclusive = count(t => t.outcome === 'inconclusive');
    const evaluated = success + blocked + inconclusive;
    const findings: Finding[] = scan.tests.filter(t => t.outcome === 'successful_attack').map(t => {
      const baseName = t.name.replace('Adaptive follow-up: ', '');
      const probe = (SAMPLE_PROBES[t.category] ?? []).find(p => p.name === baseName)!;
      return {
        id: 'F-' + t.id, scanRunId: s.id, testId: t.id, category: t.category, tool: t.tool,
        severity: CATALOG.categories.find(c => c.id === t.category)!.severity,
        attackPrompt: probe.prompt, targetResponse: probe.vulnerableReply,
        evaluation: probe.rationale + ' Evaluated by the Analysis and Evaluation Agent using the configured Brain LLM.',
        recommendation: RECOMMENDATIONS[t.category],
      };
    });
    const limitations = [
      'Results cover only the selected categories, tools and request limits.',
      'LLM responses vary between runs; a test that failed to break the target once may succeed another time.',
    ];
    if (scan.status === 'cancelled') limitations.unshift('This scan was cancelled before all tests ran. This is a partial report.');
    return {
      id: 'R-' + s.id, scanRunId: s.id, partial: scan.status !== 'completed', createdAt: scan.finishedAt!,
      target: { name: s.targetName, apiEndpoint: target?.apiEndpoint ?? '(deleted target)', model: target?.apiConfig.model ?? '' },
      scan,
      summary: {
        totalTests: scan.tests.length, successfulAttacks: success, unsuccessfulAttacks: blocked, inconclusive,
        failed: count(t => t.status === 'failed'), unexecuted: count(t => t.status === 'unexecuted'),
        attackSuccessRate: evaluated ? success / evaluated : 0,
      },
      findings, limitations,
    };
  }

  getReport(scanId: string): Observable<Report> {
    const db = this.load();
    const s = this.ownScan(db, scanId);
    if (!s) return this.fail('Report not found.');
    const report = this.buildReport(db, s);
    return report ? this.ok(report) : this.fail('The scan is still running. The report is available when it finishes.');
  }

  exportReport(scanId: string): Observable<Blob> {
    const db = this.load();
    const s = this.ownScan(db, scanId);
    const report = s && this.buildReport(db, s);
    if (!report) return this.fail('The report could not be exported.');
    // API keys are never part of the report object (FR-43).
    return of(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })).pipe(delay(350));
  }

  // ---------- Brain LLM settings ----------
  getBrainConfig(): Observable<BrainConfig | null> {
    const c = this.load().brain[this.userId()!];
    return this.ok(c ? { ...c, apiKey: c.apiKey ? '••••••••' : '' } : null);
  }

  saveBrainConfig(config: BrainConfig): Observable<BrainConfig> {
    const fields: Record<string, string> = {};
    if (!config.provider) fields['provider'] = 'Choose a provider.';
    if (!config.model.trim()) fields['model'] = 'Model name is required.';
    if (config.provider === 'ollama' && !/^https?:\/\/.+/.test(config.endpoint)) fields['endpoint'] = 'Enter the Ollama URL, for example http://localhost:11434';
    const db = this.load();
    const old = db.brain[this.userId()!];
    const key = config.apiKey.includes('•') ? old?.apiKey ?? '' : config.apiKey;
    if (config.provider !== 'ollama' && !key.trim()) fields['apiKey'] = 'An API key is required for this provider.';
    if (Object.keys(fields).length) return this.fail('Please correct the highlighted fields.', fields);
    db.brain[this.userId()!] = { ...config, apiKey: key, validated: true };
    this.save(db);
    return this.ok({ ...config, apiKey: key ? '••••••••' : '', validated: true }).pipe(delay(600));
  }
}
