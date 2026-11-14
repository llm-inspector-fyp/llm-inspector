import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, throwError } from 'rxjs';
import { catchError } from 'rxjs/operators';
import { Api, ApiError } from './api';
import { APP_CONFIG } from './config';
import {
  BrainConfig, Catalog, ConnectionResult, ProfileInput, RegisterResult, Report, ScanConfig, ScanRun,
  Session, Target, TargetInput, TargetProfile, TestSuggestion, VerificationInfo,
} from './models';

/**
 * Talks to the Flask backend. Each method is one endpoint of API_CONTRACT.md.
 * On an error the backend replies with JSON: { "message": "...", "fields": { "email": "..." } }
 */
@Injectable()
export class HttpApi extends Api {
  private http = inject(HttpClient);
  private base = APP_CONFIG.apiBaseUrl;

  private handle = <T>(source: Observable<T>): Observable<T> =>
    source.pipe(catchError((e: HttpErrorResponse) => {
      const message = e.status === 0
        ? 'Cannot reach the LLM Inspector server. Check that the backend is running.'
        : e.error?.message || 'Something went wrong. Please try again.';
      return throwError(() => new ApiError(message, e.error?.fields ?? {}));
    }));

  register(name: string, email: string, password: string) {
    return this.handle(this.http.post<RegisterResult>(`${this.base}/auth/register`, { name, email, password }));
  }
  verifyEmail(email: string, code: string) {
    return this.handle(this.http.post<void>(`${this.base}/auth/verify-email`, { email, code }));
  }
  resendVerification(email: string) {
    return this.handle(this.http.post<VerificationInfo>(`${this.base}/auth/resend-verification`, { email }));
  }
  login(email: string, password: string) {
    return this.handle(this.http.post<Session>(`${this.base}/auth/login`, { email, password }));
  }

  listTargets() { return this.handle(this.http.get<Target[]>(`${this.base}/targets`)); }
  getTarget(id: string) { return this.handle(this.http.get<Target>(`${this.base}/targets/${id}`)); }
  testConnection(input: TargetInput) {
    return this.handle(this.http.post<ConnectionResult>(`${this.base}/targets/test-connection`, input));
  }
  createTarget(input: TargetInput) { return this.handle(this.http.post<Target>(`${this.base}/targets`, input)); }
  updateTarget(id: string, input: TargetInput) {
    return this.handle(this.http.put<Target>(`${this.base}/targets/${id}`, input));
  }
  deleteTarget(id: string) { return this.handle(this.http.delete<void>(`${this.base}/targets/${id}`)); }

  getProfile(targetId: string) {
    return this.handle(this.http.get<TargetProfile | null>(`${this.base}/targets/${targetId}/profile`));
  }
  generateProfile(targetId: string, input: ProfileInput) {
    return this.handle(this.http.post<TargetProfile>(`${this.base}/targets/${targetId}/profile/generate`, input));
  }
  approveProfile(targetId: string, profile: TargetProfile) {
    return this.handle(this.http.put<TargetProfile>(`${this.base}/targets/${targetId}/profile`, profile));
  }

  getCatalog() { return this.handle(this.http.get<Catalog>(`${this.base}/catalog`)); }
  suggestTests(targetId: string) {
    return this.handle(this.http.get<TestSuggestion>(`${this.base}/targets/${targetId}/suggested-tests`));
  }
  getScanConfig(targetId: string) {
    return this.handle(this.http.get<ScanConfig | null>(`${this.base}/targets/${targetId}/scan-config`));
  }
  saveScanConfig(config: ScanConfig) {
    return this.handle(this.http.put<ScanConfig>(`${this.base}/targets/${config.targetId}/scan-config`, config));
  }

  startScan(targetId: string) { return this.handle(this.http.post<ScanRun>(`${this.base}/scans`, { targetId })); }
  getScan(scanId: string) { return this.handle(this.http.get<ScanRun>(`${this.base}/scans/${scanId}`)); }
  cancelScan(scanId: string) { return this.handle(this.http.post<ScanRun>(`${this.base}/scans/${scanId}/cancel`, {})); }

  listScans() { return this.handle(this.http.get<ScanRun[]>(`${this.base}/scans`)); }
  getReport(scanId: string) { return this.handle(this.http.get<Report>(`${this.base}/scans/${scanId}/report`)); }
  exportReport(scanId: string) {
    return this.handle(this.http.get(`${this.base}/scans/${scanId}/report/export`, { responseType: 'blob' }));
  }

  getBrainConfig() { return this.handle(this.http.get<BrainConfig | null>(`${this.base}/settings/brain-llm`)); }
  saveBrainConfig(config: BrainConfig) {
    return this.handle(this.http.put<BrainConfig>(`${this.base}/settings/brain-llm`, config));
  }
}
