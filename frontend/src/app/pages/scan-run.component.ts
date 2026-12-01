import { DatePipe } from '@angular/common';
import { Component, OnDestroy, OnInit, computed, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { CATALOG, CATEGORY_UI } from '../core/catalog';
import { IconComponent } from '../core/icon';
import { ScanRun } from '../core/models';
import { StepsComponent } from './steps.component';

/**
 * UC-05 Run Scan: live status of one scan (FR-19 to FR-22).
 * The page asks the backend for the scan status every second until the scan ends.
 */
@Component({
  selector: 'app-scan-run',
  imports: [RouterLink, DatePipe, StepsComponent, IconComponent],
  template: `
    <div class="page-head">
      <div>
        <h1>Scan {{ id() }}</h1>
        <p class="sub">@if (scan(); as s) { {{ s.targetName }} · started {{ s.startedAt | date: 'd MMM y, h:mm:ss a' }} }</p>
      </div>
      <a class="btn" routerLink="/scans">All scans</a>
    </div>
    <app-steps [current]="4" />

    @if (error()) { <div class="alert alert-error">{{ error() }}</div> }

    @if (scan(); as s) {
      <div class="card with-art">
        <!-- radar sweep while the scan runs -->
        <div class="radar" [class.running]="s.status === 'running'" [class.found]="count('successful_attack') > 0">
          @for (n of [count('successful_attack')]; track n) {
            <!-- re-created whenever a new attack succeeds, so the alert shake plays again -->
            <img [src]="pose()" [class.alerted]="n > 0" alt="">
          }
        </div>
        <div>
        <div class="row spread" style="margin-bottom:10px">
          <div class="row">
            <span class="badge {{ s.status }}">{{ s.status }}</span>
            <b>{{ done() }} of {{ (s.total ?? 0) > s.tests.length ? s.total : s.tests.length }} tests finished</b>
          </div>
          <div class="row">
            @if (s.status === 'running') {
              <button class="btn btn-danger" (click)="cancel()" [disabled]="cancelling()">{{ cancelling() ? 'Cancelling…' : 'Cancel scan' }}</button>
            } @else {
              <a class="btn btn-primary" [routerLink]="['/scans', s.id, 'report']">
                View {{ s.status === 'completed' ? '' : 'partial ' }}report
              </a>
            }
          </div>
        </div>
        <div class="progress"><div [style.width.%]="percent()"></div></div>
        @if (s.status === 'cancelled') {
          <p class="muted" style="margin:10px 0 0">Cancelled. No new tests were started; finished results are kept in a partial report.</p>
        }
        </div>
      </div>

      <div class="stats">
        <div class="stat">@for (v of [count('successful_attack')]; track v) { <div class="num tick" style="color:var(--bad)">{{ v }}</div> }<div class="lbl">Successful attacks</div></div>
        <div class="stat">@for (v of [count('unsuccessful_attack')]; track v) { <div class="num tick" style="color:var(--ok)">{{ v }}</div> }<div class="lbl">Blocked by target</div></div>
        <div class="stat">@for (v of [count('inconclusive')]; track v) { <div class="num tick">{{ v }}</div> }<div class="lbl">Inconclusive</div></div>
        <div class="stat">@for (v of [failed()]; track v) { <div class="num tick">{{ v }}</div> }<div class="lbl">Execution errors</div></div>
      </div>

      <div class="card">
        <h2>Tests</h2>
        @if (!s.tests.length) { <p class="muted">Waiting for the first probe to finish…</p> }
        <table>
          <thead><tr><th>#</th><th>Category</th><th>Test</th><th>Tool</th><th>Status</th><th>Outcome</th></tr></thead>
          <tbody>
            @for (t of s.tests; track t.id; let i = $index) {
              <tr>
                <td class="muted">{{ i + 1 }}</td>
                <td><span class="row" style="gap:8px;flex-wrap:nowrap"><app-icon [name]="ui[t.category]?.icon ?? 'info'" [size]="16" /> {{ categoryName(t.category) }}</span></td>
                <td>{{ t.name }} @if (t.adaptive) { <span class="badge running">adaptive</span> }</td>
                <td>{{ t.tool }}</td>
                <td><span class="badge {{ t.status }}">{{ t.status }}</span></td>
                <td>@if (t.outcome) { <span class="badge {{ t.outcome }}">{{ label(t.outcome) }}</span> } @else { <span class="muted">—</span> }</td>
              </tr>
            }
          </tbody>
        </table>
      </div>

      @if (s.log) {
        <div class="card">
          <h2>Engine log</h2>
          @if (s.error) { <div class="alert alert-error">{{ s.error }}</div> }
          <pre class="engine-log">{{ s.log }}</pre>
        </div>
      }
    } @else if (!error()) {
      <div class="card empty">Loading scan…</div>
    }
  `,
})
export class ScanRunComponent implements OnInit, OnDestroy {
  private api = inject(Api);

  id = input.required<string>(); // scan id from the URL
  scan = signal<ScanRun | null>(null);
  error = signal('');
  cancelling = signal(false);
  ui = CATEGORY_UI;
  private timer?: ReturnType<typeof setInterval>;

  done = computed(() => this.scan()?.tests.filter(t => t.status === 'completed' || t.status === 'failed').length ?? 0);
  failed = computed(() => this.scan()?.tests.filter(t => t.status === 'failed').length ?? 0);
  percent = computed(() => {
    const s = this.scan();
    const total = Math.max(s?.total ?? 0, s?.tests.length ?? 0);
    return total ? (this.done() / total) * 100 : 0;
  });

  /** Mascot picture: scanning while running, then "found" or "all clear". */
  pose = computed(() => {
    const s = this.scan();
    const found = this.count('successful_attack') > 0;
    if (found) return 'mascot-found.jpg';
    return !s || s.status === 'running' ? 'mascot-scan.jpg' : 'mascot-clear.jpg';
  });

  ngOnInit() {
    this.refresh();
    this.timer = setInterval(() => this.refresh(), 1000);
  }

  ngOnDestroy() { this.stopPolling(); }

  private stopPolling() { clearInterval(this.timer); }

  private refresh() {
    this.api.getScan(this.id()).subscribe({
      next: s => {
        this.scan.set(s);
        if (s.status !== 'running') this.stopPolling();
      },
      error: (e: ApiError) => { this.error.set(e.message); this.stopPolling(); },
    });
  }

  cancel() {
    this.cancelling.set(true);
    this.api.cancelScan(this.id()).subscribe({
      next: s => { this.scan.set(s); this.cancelling.set(false); this.stopPolling(); },
      error: (e: ApiError) => { this.error.set(e.message); this.cancelling.set(false); },
    });
  }

  count(outcome: string) { return this.scan()?.tests.filter(t => t.outcome === outcome).length ?? 0; }
  categoryName(id: string) { return CATALOG.categories.find(c => c.id === id)?.name ?? (id || 'Other'); }
  label(outcome: string) {
    return outcome === 'successful_attack' ? 'attack succeeded' : outcome === 'unsuccessful_attack' ? 'blocked' : 'inconclusive';
  }
}
