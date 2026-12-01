import { Observable } from 'rxjs';
import {
  BrainConfig, Catalog, ConnectionResult, ProfileInput, RegisterResult, Report, ScanConfig, ScanRun,
  Session, Target, TargetInput, TargetProfile, TestSuggestion, VerificationInfo,
} from './models';

/** Error returned by every API call. `fields` maps a form field to its message. */
export class ApiError extends Error {
  constructor(message: string, public fields: Record<string, string> = {}) {
    super(message);
  }
}

/**
 * Everything the screens need from the backend, in one place.
 * Two classes implement it:
 *   - MockApi  : keeps data in the browser, so the UI works without a backend.
 *   - HttpApi  : calls the FastAPI backend (Nalain's repo).
 * app.config.ts chooses which one is used (see core/config.ts).
 */
export abstract class Api {
  // UC-01 Register User
  abstract register(name: string, email: string, password: string): Observable<RegisterResult>;
  abstract verifyEmail(email: string, code: string): Observable<void>;
  abstract resendVerification(email: string): Observable<VerificationInfo>;
  abstract login(email: string, password: string): Observable<Session>;
  abstract logout(): Observable<void>;

  // UC-02 Register Target LLM
  abstract listTargets(): Observable<Target[]>;
  abstract getTarget(id: string): Observable<Target>;
  abstract testConnection(input: TargetInput): Observable<ConnectionResult>;
  abstract createTarget(input: TargetInput): Observable<Target>;
  abstract updateTarget(id: string, input: TargetInput): Observable<Target>;
  abstract deleteTarget(id: string): Observable<void>;

  // UC-03 Configure Target LLM
  abstract getProfile(targetId: string): Observable<TargetProfile | null>;
  abstract generateProfile(targetId: string, input: ProfileInput): Observable<TargetProfile>;
  abstract approveProfile(targetId: string, profile: TargetProfile): Observable<TargetProfile>;

  // UC-04 Select Tests and Security Tools
  abstract getCatalog(): Observable<Catalog>;
  abstract suggestTests(targetId: string): Observable<TestSuggestion>;
  abstract getScanConfig(targetId: string): Observable<ScanConfig | null>;
  abstract saveScanConfig(config: ScanConfig): Observable<ScanConfig>;

  // UC-05 Run Scan
  abstract startScan(targetId: string): Observable<ScanRun>;
  abstract getScan(scanId: string): Observable<ScanRun>;
  abstract cancelScan(scanId: string): Observable<ScanRun>;

  // UC-06 View Scan Report, UC-07 Export Report
  abstract listScans(): Observable<ScanRun[]>;
  abstract getReport(scanId: string): Observable<Report>;
  abstract exportReport(scanId: string): Observable<Blob>;

  // Brain LLM settings (FR-28)
  abstract getBrainConfig(): Observable<BrainConfig | null>;
  abstract saveBrainConfig(config: BrainConfig): Observable<BrainConfig>;
}
