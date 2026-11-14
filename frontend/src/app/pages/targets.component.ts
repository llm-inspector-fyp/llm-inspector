import { DatePipe } from '@angular/common';
import { Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { Target } from '../core/models';

/** Home screen: the user's registered targets and the next step for each one. */
@Component({
  selector: 'app-targets',
  imports: [RouterLink, DatePipe],
  template: `
    <div class="page-head">
      <div>
        <h1>Targets</h1>
        <p class="sub">LLM applications you have registered for security testing.</p>
      </div>
      <a class="btn btn-primary" routerLink="/targets/new">+ Register target</a>
    </div>

    @if (error()) { <div class="alert alert-error">{{ error() }}</div> }

    @if (loading()) {
      <div class="card empty">Loading targets…</div>
    } @else if (!targets().length) {
      <div class="card empty">
        <img class="art art-md" src="mascot-wave.jpg" alt="">
        <h2>No targets yet</h2>
        <p>Register the LLM application you want to test to get started.</p>
        <a class="btn btn-primary" routerLink="/targets/new">Register your first target</a>
      </div>
    } @else {
      @for (t of targets(); track t.id) {
        <div class="card">
          <div class="row spread">
            <div>
              <h2 style="margin-bottom:2px">{{ t.name }}</h2>
              <div class="muted small">{{ t.apiConfig.model }} · {{ t.apiEndpoint }}</div>
              <div class="muted small">Registered {{ t.registeredAt | date: 'd MMM y, h:mm a' }}</div>
            </div>
            <div class="row">
              <a class="btn btn-small" [routerLink]="['/targets', t.id, 'edit']">Edit</a>
              <button class="btn btn-small btn-danger" (click)="remove(t)">Delete</button>
            </div>
          </div>
          <div class="row" style="margin:14px 0">
            <span class="badge" [class.ok]="t.authorizationConfirmed" [class.bad]="!t.authorizationConfirmed">
              {{ t.authorizationConfirmed ? 'Authorized' : 'Not authorized' }}</span>
            <span class="badge" [class.ok]="t.connectionStatus === 'ok'" [class.bad]="t.connectionStatus === 'failed'">
              Connection {{ t.connectionStatus }}</span>
            <span class="badge" [class.ok]="t.hasApprovedProfile" [class.warn]="!t.hasApprovedProfile">
              {{ t.hasApprovedProfile ? 'Profile approved' : 'Profile needed' }}</span>
            <span class="badge" [class.ok]="t.hasScanConfig" [class.warn]="!t.hasScanConfig">
              {{ t.hasScanConfig ? 'Tests selected' : 'Tests not selected' }}</span>
          </div>
          @if (!t.hasApprovedProfile) {
            <a class="btn btn-primary" [routerLink]="['/targets', t.id, 'configure']">Next: configure target</a>
          } @else if (!t.hasScanConfig) {
            <a class="btn btn-primary" [routerLink]="['/targets', t.id, 'scan-setup']">Next: select tests and tools</a>
          } @else {
            <a class="btn btn-primary" [routerLink]="['/targets', t.id, 'scan-setup']">Review setup and run scan</a>
          }
        </div>
      }
    }
  `,
})
export class TargetsComponent {
  private api = inject(Api);
  targets = signal<Target[]>([]);
  loading = signal(true);
  error = signal('');

  constructor() { this.load(); }

  load() {
    this.api.listTargets().subscribe({
      next: list => { this.targets.set(list); this.loading.set(false); },
      error: (e: ApiError) => { this.error.set(e.message); this.loading.set(false); },
    });
  }

  remove(t: Target) {
    if (!confirm(`Delete target "${t.name}"? Its profile and test selection are deleted too.`)) return;
    this.api.deleteTarget(t.id).subscribe({
      next: () => this.load(),
      error: (e: ApiError) => this.error.set(e.message),
    });
  }
}
