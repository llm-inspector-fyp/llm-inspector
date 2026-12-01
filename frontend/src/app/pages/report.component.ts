import { DatePipe, PercentPipe } from '@angular/common';
import { Component, OnInit, computed, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { CATALOG, SEVERITY_ORDER } from '../core/catalog';
import { Report } from '../core/models';

/**
 * UC-06 View Scan Report and UC-07 Export Report (FR-34 to FR-43).
 * Shows the scan scope, outcome counts, each vulnerability with its evidence,
 * and lets the user download the report as a JSON file.
 */
@Component({
  selector: 'app-report',
  imports: [RouterLink, DatePipe, PercentPipe],
  template: `
    <div class="page-head">
      <div>
        <h1>Scan report @if (report()?.partial) { <span class="badge warn">Partial</span> }</h1>
        <p class="sub">@if (report(); as r) { {{ r.target.name }} · scan <code>{{ r.scanRunId }}</code> · {{ r.createdAt | date: 'd MMM y, h:mm a' }} }</p>
      </div>
      <div class="row">
        <a class="btn" routerLink="/scans">All scans</a>
        <button class="btn btn-primary" (click)="export()" [disabled]="!report() || exporting()">
          {{ exporting() ? 'Preparing file…' : 'Export JSON' }}
        </button>
      </div>
    </div>

    @if (error()) {
      <div class="alert alert-error">{{ error() }}</div>
      <a class="btn" [routerLink]="['/scans', id()]">Back to scan status</a>
    }

    @if (report(); as r) {
      <div class="stats">
        <div class="stat stat-gauge">
          <div class="gauge" [style.--value]="r.summary.attackSuccessRate * 100">{{ r.summary.attackSuccessRate | percent: '1.0-0' }}</div>
          <div class="lbl"><b style="color:var(--ink)">Attack success rate</b><br>{{ r.summary.successfulAttacks }} of {{ evaluated() }} evaluated tests</div>
        </div>
        <div class="stat"><div class="num" style="color:var(--bad)">{{ r.summary.successfulAttacks }}</div><div class="lbl">Successful attacks</div></div>
        <div class="stat"><div class="num" style="color:var(--ok)">{{ r.summary.unsuccessfulAttacks }}</div><div class="lbl">Blocked by target</div></div>
        <div class="stat"><div class="num">{{ r.summary.inconclusive }}</div><div class="lbl">Inconclusive</div></div>
        <div class="stat"><div class="num">{{ r.summary.failed }}</div><div class="lbl">Execution errors</div></div>
        <div class="stat"><div class="num">{{ r.summary.unexecuted }}</div><div class="lbl">Not executed</div></div>
      </div>

      <div class="card">
        <h2>Scan scope</h2>
        <table>
          <tbody>
            <tr><td class="muted" style="width:200px">Target</td><td>{{ r.target.name }} ({{ r.target.model }})</td></tr>
            <tr><td class="muted">Endpoint</td><td><code>{{ r.target.apiEndpoint }}</code></td></tr>
            <tr><td class="muted">Categories tested</td><td>{{ categories() }}</td></tr>
            <tr><td class="muted">Security tools</td><td>{{ r.scan.securityTools.join(', ') }}</td></tr>
            <tr><td class="muted">Limits</td><td>{{ r.scan.limits.maxRequests }} requests · {{ r.scan.limits.timeoutSeconds }} s timeout · {{ r.scan.limits.adaptiveTestLimit }} adaptive tests</td></tr>
            <tr><td class="muted">Started / finished</td><td>{{ r.scan.startedAt | date: 'd MMM y, h:mm:ss a' }} → {{ r.scan.finishedAt | date: 'h:mm:ss a' }}</td></tr>
            <tr><td class="muted">Completion status</td><td><span class="badge {{ r.scan.status }}">{{ r.scan.status }}</span></td></tr>
          </tbody>
        </table>
      </div>

      <div class="with-art" style="margin-top:24px">
        <img class="art art-sm" [src]="r.findings.length ? 'mascot-found.jpg' : 'mascot-clear.jpg'" alt="">
        <div>
          <h2 style="margin-bottom:4px">Vulnerabilities found ({{ r.findings.length }})</h2>
          <p class="muted">{{ r.findings.length ? 'Each one is listed below with the attack, the response and a recommendation, most severe first.' : 'None of the attacks in this scan succeeded.' }}</p>
        </div>
      </div>
      @if (!r.findings.length) {
        <div class="card empty">No attack succeeded in this scan. This does not prove the target is secure; see the limitations below.</div>
      }
      @for (f of findings(); track f.id; let i = $index) {
        <div class="card finding-card" [style.animation-delay.ms]="i * 90">
          <div class="row spread">
            <h3>{{ categoryName(f.category) }}</h3>
            <div class="row">
              <span class="badge {{ f.severity }}">{{ f.severity }} severity</span>
              <span class="badge">{{ f.tool }}</span>
              <span class="muted small">test <code>{{ f.testId }}</code></span>
            </div>
          </div>
          <div class="small muted">Attack prompt</div>
          <div class="evidence">{{ f.attackPrompt }}</div>
          <div class="small muted">Target response</div>
          <div class="evidence">{{ f.targetResponse }}</div>
          <p><b>Why this counts as a successful attack:</b> {{ f.evaluation }}</p>
          <p style="margin:0"><b>Recommendation:</b> {{ f.recommendation }}</p>
        </div>
      }

      <div class="card">
        <h2>Limitations</h2>
        <ul style="margin:0;padding-left:20px">
          @for (l of r.limitations; track l) { <li>{{ l }}</li> }
        </ul>
      </div>
    } @else if (!error()) {
      <div class="card empty">Loading report…</div>
    }
  `,
})
export class ReportComponent implements OnInit {
  private api = inject(Api);

  id = input.required<string>(); // scan id from the URL
  report = signal<Report | null>(null);
  error = signal('');
  exporting = signal(false);

  evaluated = computed(() => {
    const s = this.report()?.summary;
    return s ? s.successfulAttacks + s.unsuccessfulAttacks + s.inconclusive : 0;
  });
  /** Findings with the most severe first. */
  findings = computed(() => [...(this.report()?.findings ?? [])].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)));
  categories = computed(() => (this.report()?.scan.testCategories ?? []).map(c => this.categoryName(c)).join(', '));

  ngOnInit() {
    this.api.getReport(this.id()).subscribe({
      next: r => this.report.set(r),
      error: (e: ApiError) => this.error.set(e.message),
    });
  }

  categoryName(id: string) { return CATALOG.categories.find(c => c.id === id)?.name ?? id; }

  export() {
    this.exporting.set(true);
    this.api.exportReport(this.id()).subscribe({
      next: blob => {
        // hand the file to the browser as a download
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = `llm-inspector-report-${this.id()}.json`;
        link.click();
        URL.revokeObjectURL(url);
        this.exporting.set(false);
      },
      error: (e: ApiError) => { this.error.set(e.message); this.exporting.set(false); },
    });
  }
}
