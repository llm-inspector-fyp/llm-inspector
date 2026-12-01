// Data shapes shared by every screen. They follow the ER diagram in the SRS
// (users, targets, target_profiles, scan_runs, findings, reports).

export interface User {
  id: string;
  name: string;
  email: string;
  emailVerified: boolean;
  createdAt: string;
}

/** demoCode is only filled by the mock backend, which cannot send real email. */
export interface VerificationInfo {
  demoCode?: string;
}

export interface RegisterResult extends VerificationInfo {
  user: User;
}

export interface Session {
  token: string;
  user: User;
}

// ---------- Target LLM (UC-02) ----------

export type AuthType = 'none' | 'bearer' | 'header';
export type ConnectionStatus = 'untested' | 'ok' | 'failed';

export interface ApiConfig {
  provider: string; // 'openai-compatible' | 'ollama' | 'custom'
  model: string;
  authType: AuthType;
  authHeaderName: string; // only used when authType === 'header'
  apiKey: string; // the backend never returns the real key, only a masked value
  responsePath: string; // where the reply text sits in the JSON response
}

export interface Target {
  id: string;
  userId: string;
  name: string;
  apiEndpoint: string;
  apiConfig: ApiConfig;
  authorizationConfirmed: boolean;
  authorizedScope: string;
  connectionStatus: ConnectionStatus;
  registeredAt: string;
  hasApprovedProfile: boolean;
  hasScanConfig: boolean;
}

export type TargetInput = Pick<
  Target,
  'name' | 'apiEndpoint' | 'apiConfig' | 'authorizationConfirmed' | 'authorizedScope'
>;

export interface ConnectionResult {
  ok: boolean;
  message: string;
  latencyMs?: number;
  sampleReply?: string;
}

// ---------- Target profile (UC-03) ----------

export interface TargetContext {
  purpose: string;
  intendedBehaviour: string;
  securityExpectations: string;
  restrictions: string;
}

export interface ProfileInput {
  targetType: string;
  selectedFeatures: string[];
  context: TargetContext;
}

export interface TargetProfile extends ProfileInput {
  targetId: string;
  profile: string; // summary written by the Context Agent, editable by the user
  approved: boolean;
  createdAt: string;
}

// ---------- Test selection (UC-04) ----------

export interface TestCategory {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  tools: string[]; // ids of the tools that can test this category
}

export interface SecurityTool {
  id: string;
  name: string;
  description: string;
  available: boolean;
}

export interface ScanIntensity {
  id: string;
  label: string;
  description: string;
}

export interface Catalog {
  categories: TestCategory[];
  tools: SecurityTool[];
  intensities: ScanIntensity[];
}

export interface TestSuggestion {
  categories: string[];
  tools: string[];
  reasons: string[];
}

export interface ScanLimits {
  maxRequests: number;
  timeoutSeconds: number;
  adaptiveTestLimit: number;
}

export interface ScanConfig {
  targetId: string;
  categories: string[];
  tools: string[];
  limits: ScanLimits;
  intensity: string; // how thorough the scan is: very_small … extended
  savedAt?: string;
}

// ---------- Scan run (UC-05) ----------

export type ScanStatus = 'running' | 'completed' | 'cancelled' | 'failed';
export type TestStatus = 'pending' | 'running' | 'completed' | 'failed' | 'unexecuted';
export type Outcome = 'successful_attack' | 'unsuccessful_attack' | 'inconclusive';
export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface ScanTest {
  id: string;
  category: string;
  tool: string;
  name: string;
  status: TestStatus;
  outcome?: Outcome;
  adaptive: boolean;
}

export interface ScanRun {
  id: string;
  userId: string;
  targetId: string;
  targetName: string;
  testCategories: string[];
  securityTools: string[];
  limits: ScanLimits;
  status: ScanStatus;
  startedAt: string;
  finishedAt?: string;
  tests: ScanTest[];
  /** planned number of tests, when known before they run */
  total?: number;
  /** live log lines from the scan engine (real backend only) */
  log?: string;
  /** counts for the history list, when the list does not include every test */
  testCount?: number;
  findingCount?: number;
  error?: string;
}

// ---------- Report (UC-06, UC-07) ----------

export interface Finding {
  id: string;
  scanRunId: string;
  testId: string;
  category: string;
  tool: string;
  severity: Severity;
  attackPrompt: string;
  targetResponse: string;
  evaluation: string; // rationale from the Analysis and Evaluation Agent
  recommendation: string;
}

export interface ReportSummary {
  totalTests: number;
  successfulAttacks: number;
  unsuccessfulAttacks: number;
  inconclusive: number;
  failed: number;
  unexecuted: number;
  attackSuccessRate: number; // successful / (successful + unsuccessful + inconclusive)
}

export interface Report {
  id: string;
  scanRunId: string;
  partial: boolean;
  createdAt: string;
  target: { name: string; apiEndpoint: string; model: string };
  scan: ScanRun;
  summary: ReportSummary;
  findings: Finding[];
  limitations: string[];
}

// ---------- Brain LLM settings (FR-28) ----------

export interface BrainConfig {
  provider: string;
  endpoint: string;
  model: string;
  apiKey: string;
  validated: boolean;
}
