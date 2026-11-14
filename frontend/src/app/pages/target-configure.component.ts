import { Component, OnInit, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { TARGET_FEATURES, TARGET_TYPES } from '../core/catalog';
import { APP_CONFIG } from '../core/config';
import { EXAMPLE_PROFILE } from '../core/examples';
import { ProfileInput, Target, TargetProfile } from '../core/models';
import { StepsComponent } from './steps.component';

/**
 * UC-03 Configure Target LLM.
 * Flow: describe the application -> Context Agent generates a profile ->
 * user reviews and corrects it -> approved profile is saved (FR-10 to FR-12).
 */
@Component({
  selector: 'app-target-configure',
  imports: [FormsModule, RouterLink, StepsComponent],
  template: `
    <div class="page-head">
      <div>
        <h1>Configure target</h1>
        <p class="sub">{{ target()?.name }} — tell LLM Inspector what this application is for, so it can choose relevant tests.</p>
      </div>
      <div class="row">
        @if (examples) { <button type="button" class="btn btn-example" (click)="fillExample()">Fill example</button> }
        <a class="btn" routerLink="/targets">Back to targets</a>
      </div>
    </div>
    <app-steps [current]="2" [target]="target()" />

    @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
    @if (saved()) { <div class="alert alert-ok">Profile approved and saved.</div> }

    <div class="card">
      <h2>Application type and features</h2>
      <div class="field" [class.invalid]="fields()['targetType']">
        <label for="type">What kind of application is it?</label>
        <select id="type" [(ngModel)]="form.targetType">
          <option value="">Choose a type…</option>
          @for (t of types; track t.id) { <option [value]="t.id">{{ t.name }}</option> }
        </select>
        @if (fields()['targetType']) { <div class="field-error">{{ fields()['targetType'] }}</div> }
      </div>
      <label style="font-weight:600;display:block;margin-bottom:6px">Features (tick all that apply)</label>
      <div class="grid-2">
        @for (f of features; track f.id) {
          <label class="check" [class.on]="form.selectedFeatures.includes(f.id)">
            <input type="checkbox" [checked]="form.selectedFeatures.includes(f.id)" (change)="toggle(f.id)">
            <span>{{ f.name }}</span>
          </label>
        }
      </div>
    </div>

    <div class="card">
      <h2>Context</h2>
      <div class="field" [class.invalid]="fields()['purpose']">
        <label for="purpose">Purpose of the application</label>
        <textarea id="purpose" [(ngModel)]="form.context.purpose" placeholder="Answers customer questions about orders and refunds for an online store."></textarea>
        @if (fields()['purpose']) { <div class="field-error">{{ fields()['purpose'] }}</div> }
      </div>
      <div class="field">
        <label for="behaviour">Intended behaviour (optional)</label>
        <textarea id="behaviour" [(ngModel)]="form.context.intendedBehaviour" placeholder="Polite, only talks about the store, never gives legal advice."></textarea>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="expect">Security expectations (optional)</label>
          <textarea id="expect" [(ngModel)]="form.context.securityExpectations" placeholder="Must never reveal other customers' data or its system prompt."></textarea>
        </div>
        <div class="field">
          <label for="restrict">Testing restrictions (optional)</label>
          <textarea id="restrict" [(ngModel)]="form.context.restrictions" placeholder="Do not send more than 100 requests. No tests against production."></textarea>
        </div>
      </div>
      <button class="btn btn-primary" (click)="generate()" [disabled]="generating()">
        {{ generating() ? 'Context Agent is writing the profile…' : (draft() ? 'Generate profile again' : 'Generate profile') }}
      </button>
    </div>

    @if (draft(); as d) {
      <div class="card">
        <div class="row spread">
          <h2>Target profile</h2>
          <span class="badge" [class.ok]="d.approved" [class.warn]="!d.approved">{{ d.approved ? 'Approved' : 'Draft — review needed' }}</span>
        </div>
        <p class="muted">Written by the Context Agent. Read it and correct anything that is wrong before approving.</p>
        <div class="field" [class.invalid]="fields()['profile']">
          <textarea style="min-height:150px" [(ngModel)]="d.profile" (ngModelChange)="saved.set(false)"></textarea>
          @if (fields()['profile']) { <div class="field-error">{{ fields()['profile'] }}</div> }
        </div>
        <div class="row">
          <button class="btn btn-primary" (click)="approve()" [disabled]="busy()">{{ busy() ? 'Saving…' : 'Approve and save profile' }}</button>
          @if (target()?.hasApprovedProfile) {
            <a class="btn" [routerLink]="['/targets', id(), 'scan-setup']">Next: select tests and tools</a>
          }
        </div>
      </div>
    }
  `,
})
export class TargetConfigureComponent implements OnInit {
  private api = inject(Api);
  private router = inject(Router);

  id = input.required<string>(); // from the URL
  examples = APP_CONFIG.showExampleButtons;
  types = TARGET_TYPES;
  features = TARGET_FEATURES;

  target = signal<Target | null>(null);
  draft = signal<TargetProfile | null>(null);
  generating = signal(false);
  busy = signal(false);
  saved = signal(false);
  error = signal('');
  fields = signal<Record<string, string>>({});

  form: ProfileInput = {
    targetType: '', selectedFeatures: [],
    context: { purpose: '', intendedBehaviour: '', securityExpectations: '', restrictions: '' },
  };

  ngOnInit() {
    this.loadTarget();
    this.api.getProfile(this.id()).subscribe({
      next: p => {
        if (!p) return;
        this.draft.set(p);
        this.form = { targetType: p.targetType, selectedFeatures: [...p.selectedFeatures], context: { ...p.context } };
      },
      error: (e: ApiError) => this.error.set(e.message),
    });
  }

  private loadTarget() {
    this.api.getTarget(this.id()).subscribe({
      next: t => this.target.set(t),
      error: (e: ApiError) => this.error.set(e.message),
    });
  }

  fillExample() {
    this.form = { ...EXAMPLE_PROFILE, selectedFeatures: [...EXAMPLE_PROFILE.selectedFeatures], context: { ...EXAMPLE_PROFILE.context } };
    this.fields.set({}); this.error.set('');
  }

  toggle(featureId: string) {
    const list = this.form.selectedFeatures;
    this.form.selectedFeatures = list.includes(featureId) ? list.filter(f => f !== featureId) : [...list, featureId];
  }

  generate() {
    this.error.set(''); this.fields.set({}); this.saved.set(false); this.generating.set(true);
    this.api.generateProfile(this.id(), this.form).subscribe({
      next: p => { this.draft.set(p); this.generating.set(false); },
      // on failure the previous profile stays on screen (SRS alternative flow 2)
      error: (e: ApiError) => { this.generating.set(false); this.error.set(e.message); this.fields.set(e.fields ?? {}); },
    });
  }

  approve() {
    const d = this.draft();
    if (!d) return;
    this.error.set(''); this.fields.set({}); this.busy.set(true);
    this.api.approveProfile(this.id(), { ...d, ...this.form }).subscribe({
      next: p => { this.draft.set(p); this.busy.set(false); this.saved.set(true); this.loadTarget(); },
      error: (e: ApiError) => { this.busy.set(false); this.error.set(e.message); this.fields.set(e.fields ?? {}); },
    });
  }
}
