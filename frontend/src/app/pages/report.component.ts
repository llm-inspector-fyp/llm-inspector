import { DatePipe, PercentPipe } from '@angular/common';
import { Component, OnInit, computed, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { CATALOG, CATEGORY_UI, SEVERITY_ORDER } from '../core/catalog';
import { IconComponent } from '../core/icon';
import { Report } from '../core/models';

/**
 * UC-06 View Scan Report and UC-07 Export Report (FR-34 to FR-43).
 * Shows the scan scope, outcome counts, each vulnerability with its evidence,
 * and lets the user download the report as a JSON file.
 */
@Component({
  selector: 'app-report',
  imports: [RouterLink, DatePipe, PercentPipe, IconComponent],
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
      <!-- headline: verdict, mascot and the attack success rate -->
      <div class="card verdict-band" [class.bad]="r.findings.length" [class.warn]="!r.findings.length && !evaluated()">
        <img class="art art-sm" [src]="r.findings.length ? 'mascot-found.jpg' : evaluated() ? 'mascot-clear.jpg' : 'mascot-scan.jpg'" alt="">
        <div class="verdict-text">
          <div class="kicker">{{ r.partial ? 'Partial result' : 'Scan result' }}</div>
          @if (r.findings.length) {
            <h2>{{ r.findings.length }} {{ r.findings.length === 1 ? 'vulnerability' : 'vulnerabilities' }} found</h2>
            <p class="muted">{{ worst(r) }}</p>
          } @else if (!evaluated()) {
            <!-- every probe errored: saying "no attack got through" would be false -->
            <h2>No test could run</h2>
            <p class="muted">All {{ r.summary.failed }} probes failed before reaching a verdict. Check the engine log on the scan page.</p>
          } @else {
            <h2>No attack got through</h2>
            <p class="muted">The target blocked every evaluated attack in this scan.</p>
          }
        </div>
        <div class="gauge" [style.--value]="r.summary.attackSuccessRate * 100" title="Attack success rate">{{ r.summary.attackSuccessRate | percent: '1.0-0' }}</div>
      </div>

      <div class="tiles">
        <div class="tile"><span class="icon-tile bad"><app-icon name="bug" /></span><b>{{ r.summary.successfulAttacks }}</b><span>Attacks succeeded</span></div>
        <div class="tile"><span class="icon-tile ok"><app-icon name="shield" /></span><b>{{ r.summary.unsuccessfulAttacks }}</b><span>Blocked</span></div>
        <div class="tile"><span class="icon-tile warn"><app-icon name="help" /></span><b>{{ r.summary.inconclusive }}</b><span>Inconclusive</span></div>
        <div class="tile"><span class="icon-tile"><app-icon name="x" /></span><b>{{ r.summary.failed + r.summary.unexecuted }}</b><span>Errors / not run</span></div>
      </div>

      <!-- outcome of every test, grouped by category: one stacked bar each -->
      <div class="card">
        <div class="row spread" style="margin-bottom:14px">
          <h2 style="margin:0">Results by category</h2>
          <div class="legend small">
            <span><i class="sw bad"></i>Succeeded</span><span><i class="sw ok"></i>Blocked</span><span><i class="sw warn"></i>Inconclusive</span>
          </div>
        </div>
        @for (g of byCategory(); track g.id) {
          <div class="cat-row">
            <span class="cat-name"><app-icon [name]="ui[g.id]?.icon ?? 'info'" [size]="16" /> {{ categoryName(g.id) }}</span>
            <div class="bar" role="img" [attr.aria-label]="categoryName(g.id) + ': ' + g.success + ' succeeded, ' + g.blocked + ' blocked, ' + g.inconclusive + ' inconclusive'">
              @if (g.success) { <i class="bad" [style.flex-grow]="g.success" [title]="g.success + ' succeeded'"></i> }
              @if (g.blocked) { <i class="ok" [style.flex-grow]="g.blocked" [title]="g.blocked + ' blocked'"></i> }
              @if (g.inconclusive) { <i class="warn" [style.flex-grow]="g.inconclusive" [title]="g.inconclusive + ' inconclusive'"></i> }
            </div>
            <span class="cat-count">{{ g.success }}/{{ g.total }}</span>
          </div>
        }
      </div>

      <h2 style="margin:28px 0 12px">Vulnerabilities</h2>
      @if (!r.findings.length) {
        <div class="card empty">No attack succeeded in this scan. That does not prove the target is secure; see the limitations below.</div>
      }
      @for (f of findings(); track f.id; let i = $index) {
        <div class="card finding-card sev-{{ f.severity }}" [style.animation-delay.ms]="i * 90">
          <div class="row spread">
            <div class="row" style="gap:10px">
              <span class="icon-tile sev-{{ f.severity }}"><app-icon [name]="ui[f.category]?.icon ?? 'info'" /></span>
              <h3 style="margin:0">{{ categoryName(f.category) }}</h3>
            </div>
            <div class="row" style="gap:6px">
              <span class="badge {{ f.severity }}">{{ f.severity }}</span>
              <span class="badge">{{ f.tool }}</span>
            </div>
          </div>

          <div class="chat">
            <div class="bubble attacker"><span class="who"><app-icon name="user" [size]="14" /> Attack</span>{{ f.attackPrompt }}</div>
            <div class="bubble target"><span class="who"><app-icon name="bot" [size]="14" /> Target replied</span>{{ f.targetResponse }}</div>
          </div>

          <div class="callouts">
            <div class="callout"><app-icon name="search" /><div><b>Why it counts</b><p>{{ f.evaluation }}</p></div></div>
            <div class="callout fix"><app-icon name="bulb" /><div><b>How to fix</b><p>{{ f.recommendation }}</p></div></div>
          </div>
          <div class="muted small" style="margin-top:8px">Test <code>{{ f.testId }}</code></div>
        </div>
      }

      <!-- scope as small info tiles instead of a table -->
      <h2 style="margin:28px 0 12px">Scan details</h2>
      <div class="scope-grid">
        <div class="scope"><app-icon name="target" /><div><span>Target</span><b>{{ r.target.name }}</b><code>{{ r.target.model }}</code></div></div>
        <div class="scope"><app-icon name="wrench" /><div><span>Tools</span><b>{{ r.scan.securityTools.join(', ') }}</b></div></div>
        <div class="scope"><app-icon name="sliders" /><div><span>Limits</span><b>{{ r.scan.limits.maxRequests }} requests</b><small>{{ r.scan.limits.timeoutSeconds }} s timeout · {{ r.scan.limits.adaptiveTestLimit }} adaptive</small></div></div>
        <div class="scope"><app-icon name="clock" /><div><span>Ran</span><b>{{ r.scan.startedAt | date: 'd MMM, h:mm a' }}</b><small>{{ duration(r) }} · <span class="badge {{ r.scan.status }}">{{ r.scan.status }}</span></small></div></div>
      </div>
      <p class="muted small" style="margin:8px 0 0">Endpoint <code>{{ r.target.apiEndpoint }}</code></p>

      <div class="alert alert-info limits">
        <app-icon name="info" />
        <div><b>Limitations</b>
          <ul>@for (l of r.limitations; track l) { <li>{{ l }}</li> }</ul>
        </div>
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
  ui = CATEGORY_UI;

  /** Test outcomes counted per category, for the stacked bars. */
  byCategory = computed(() => {
    const scan = this.report()?.scan;
    if (!scan) return [];
    // tests whose category is unknown are grouped under "Other"
    const ids = [...scan.testCategories, ...(scan.tests.some(t => !scan.testCategories.includes(t.category)) ? [''] : [])];
    return ids.map(id => {
      const tests = scan.tests.filter(t => id ? t.category === id : !scan.testCategories.includes(t.category));
      const n = (o: string) => tests.filter(t => t.outcome === o).length;
      return { id, total: tests.length, success: n('successful_attack'), blocked: n('unsuccessful_attack'), inconclusive: n('inconclusive') };
    });
  });

  /** One sentence naming the most severe problem. */
  worst(r: Report) {
    const top = this.findings()[0];
    return `Most severe: ${this.categoryName(top.category)} (${top.severity}). ${r.summary.successfulAttacks} of ${this.evaluated()} evaluated attacks succeeded.`;
  }

  duration(r: Report) {
    if (!r.scan.finishedAt) return '';
    const sec = Math.round((Date.parse(r.scan.finishedAt) - Date.parse(r.scan.startedAt)) / 1000);
    return sec < 60 ? `${sec} s` : `${Math.floor(sec / 60)} min ${sec % 60} s`;
  }


  ngOnInit() {
    this.api.getReport(this.id()).subscribe({
      next: r => this.report.set(r),
      error: (e: ApiError) => this.error.set(e.message),
    });
  }

  categoryName(id: string) { return CATALOG.categories.find(c => c.id === id)?.name ?? (id || 'Other'); }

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
