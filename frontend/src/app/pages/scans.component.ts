import { DatePipe } from '@angular/common';
import { Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { ScanRun } from '../core/models';

/** UC-06 (first half): the user's scan history (FR-39). */
@Component({
  selector: 'app-scans',
  imports: [RouterLink, DatePipe],
  template: `
    <div class="page-head">
      <div>
        <h1>Scans &amp; reports</h1>
        <p class="sub">Every scan you have run, newest first.</p>
      </div>
    </div>

    @if (error()) { <div class="alert alert-error">{{ error() }}</div> }

    @if (loading()) {
      <div class="card empty">Loading scans…</div>
    } @else if (!scans().length) {
      <div class="card empty">
        <img class="art art-md" src="mascot-scan.jpg" alt="">
        <h2>No scans yet</h2>
        <p>Run a scan on one of your targets and its report will appear here.</p>
        <a class="btn btn-primary" routerLink="/targets">Go to targets</a>
      </div>
    } @else {
      <div class="card">
        <table>
          <thead><tr><th>Scan</th><th>Target</th><th>Started</th><th>Status</th><th>Tests</th><th>Findings</th><th></th></tr></thead>
          <tbody>
            @for (s of scans(); track s.id) {
              <tr>
                <td><code>{{ s.id }}</code></td>
                <td>{{ s.targetName }}</td>
                <td>{{ s.startedAt | date: 'd MMM y, h:mm a' }}</td>
                <td><span class="badge {{ s.status }}">{{ s.status }}</span></td>
                <td>{{ s.testCount ?? s.tests.length }}</td>
                <td>{{ s.findingCount ?? attacks(s) }}</td>
                <td>
                  @if (s.status === 'running') {
                    <a class="btn btn-small" [routerLink]="['/scans', s.id]">Watch progress</a>
                  } @else {
                    <a class="btn btn-small btn-primary" [routerLink]="['/scans', s.id, 'report']">Open report</a>
                  }
                </td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    }
  `,
})
export class ScansComponent {
  private api = inject(Api);
  scans = signal<ScanRun[]>([]);
  loading = signal(true);
  error = signal('');

  constructor() {
    this.api.listScans().subscribe({
      next: list => { this.scans.set(list); this.loading.set(false); },
      error: (e: ApiError) => { this.error.set(e.message); this.loading.set(false); },
    });
  }

  attacks(s: ScanRun) { return s.tests.filter(t => t.outcome === 'successful_attack').length; }
}
