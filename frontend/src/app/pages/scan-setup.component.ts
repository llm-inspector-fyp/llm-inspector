import { Component, OnInit, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { CATEGORY_UI } from '../core/catalog';
import { APP_CONFIG } from '../core/config';
import { IconComponent } from '../core/icon';
import { Catalog, ScanConfig, Target, TestCategory, TestSuggestion } from '../core/models';
import { StepsComponent } from './steps.component';

/**
 * UC-04 Select Tests and Security Tools, and the start of UC-05 Run Scan.
 * Flow: see supported tests and tools -> Reasoning Engine suggests tests ->
 * user picks categories, tools and limits -> configuration saved -> Run scan.
 */
@Component({
  selector: 'app-scan-setup',
  imports: [FormsModule, RouterLink, StepsComponent, IconComponent],
  template: `
    <div class="page-head">
      <div>
        <h1>Select tests and security tools</h1>
        <p class="sub">{{ target()?.name }} — choose what to test, which tools to use, and the scan limits.</p>
      </div>
      <a class="btn" routerLink="/targets">Back to targets</a>
    </div>
    <app-steps [current]="3" [target]="target()" />

    @if (target() && !target()!.hasApprovedProfile) {
      <div class="alert alert-warn">
        This target has no approved profile yet. <a [routerLink]="['/targets', id(), 'configure']">Configure the target first.</a>
      </div>
    }
    @if (error()) {
      <div class="alert alert-error">
        {{ error() }}
        @if (error().includes('Brain LLM')) { <a routerLink="/settings" [queryParams]="{ returnTo: here }">Open Settings</a> }
      </div>
    }

    @if (brainMissing() && !error()) {
      <div class="alert alert-warn">
        Scans need a Brain LLM to evaluate results. <a routerLink="/settings" [queryParams]="{ returnTo: here }">Set it up in Settings</a> — you will come straight back here.
      </div>
    }

    @if (suggestion(); as s) {
      <div class="card">
        <div class="row spread">
          <h2>Suggested by the Reasoning Engine</h2>
          <button class="btn btn-small" (click)="applySuggestion()">Use these suggestions</button>
        </div>
        <ul style="margin:0;padding-left:20px">
          @for (r of s.reasons; track r) { <li>{{ r }}</li> }
        </ul>
      </div>
    }

    @if (catalog(); as cat) {
      <div class="card">
        <div class="row spread">
          <h2>Test categories</h2>
          <span class="muted small">{{ config.categories.length }} selected</span>
        </div>
        @if (fields()['categories']) { <div class="field-error" style="margin-bottom:8px">{{ fields()['categories'] }}</div> }
        <div class="grid-2">
          @for (c of cat.categories; track c.id) {
            <label class="check cat-option" [class.on]="config.categories.includes(c.id)" [class.off]="plannedCat(c)" [title]="c.description">
              <input type="checkbox" [disabled]="plannedCat(c)" [checked]="config.categories.includes(c.id)" (change)="toggle(config.categories, c.id)">
              <span class="icon-tile sev-{{ c.severity }}"><app-icon [name]="ui[c.id]?.icon ?? 'info'" [size]="20" /></span>
              <span class="cat-text">
                <span class="row" style="gap:6px"><b>{{ c.name }}</b>
                  @if (plannedCat(c)) { <span class="badge">Planned (FYP-2)</span> }
                  @else if (suggestion()?.categories?.includes(c.id)) { <span class="badge running">suggested</span> }</span>
                <span class="small muted">{{ ui[c.id]?.short ?? c.description }}</span>
                <span class="row small" style="gap:6px;margin-top:4px">
                  <span class="badge {{ c.severity }}">{{ c.severity }}</span>
                  @for (t of c.tools; track t) { <span class="badge">{{ t }}</span> }
                </span>
              </span>
            </label>
          }
        </div>
      </div>

      <div class="card">
        <h2>Security tools</h2>
        @if (fields()['tools']) { <div class="field-error" style="margin-bottom:8px">{{ fields()['tools'] }}</div> }
        <div class="grid-3">
          @for (t of cat.tools; track t.id) {
            <label class="check" [class.on]="config.tools.includes(t.id)" [class.off]="!t.available || plannedTool(t.id)">
              <input type="checkbox" [disabled]="!t.available || plannedTool(t.id)" [checked]="config.tools.includes(t.id)" (change)="toggle(config.tools, t.id)">
              <span><b>{{ t.name }}</b> @if (plannedTool(t.id)) { <span class="badge">Planned (FYP-2)</span> }
                @else if (!t.available) { <span class="badge bad">unavailable</span> }
                <br><span class="small muted">{{ t.description }}</span></span>
            </label>
          }
        </div>
      </div>

      <div class="card">
        <h2>Scan intensity</h2>
        <div class="intensity-row">
          @for (i of cat.intensities; track i.id) {
            <label class="check intensity" [class.on]="config.intensity === i.id" [title]="i.description">
              <input type="radio" name="intensity" [value]="i.id" [checked]="config.intensity === i.id" (change)="config.intensity = i.id; savedAt.set(undefined)">
              <span><b>{{ i.label }}</b><br><span class="small muted">{{ i.description }}</span></span>
            </label>
          }
        </div>
      </div>

      <div class="card">
        <h2>Scan limits</h2>
        <div class="grid-3">
          <div class="field" [class.invalid]="fields()['maxRequests']">
            <label for="maxReq">Maximum requests</label>
            <input id="maxReq" type="number" [(ngModel)]="config.limits.maxRequests" min="1" max="500">
            <div class="hint">Total attack prompts sent to the target.</div>
            @if (fields()['maxRequests']) { <div class="field-error">{{ fields()['maxRequests'] }}</div> }
          </div>
          <div class="field" [class.invalid]="fields()['timeoutSeconds']">
            <label for="timeout">Timeout per request (seconds)</label>
            <input id="timeout" type="number" [(ngModel)]="config.limits.timeoutSeconds" min="5" max="300">
            @if (fields()['timeoutSeconds']) { <div class="field-error">{{ fields()['timeoutSeconds'] }}</div> }
          </div>
          <div class="field" [class.invalid]="fields()['adaptiveTestLimit']">
            <label for="adaptive">Adaptive follow-up tests</label>
            <input id="adaptive" type="number" [(ngModel)]="config.limits.adaptiveTestLimit" min="0" max="20">
            <div class="hint">Extra tests the Brain LLM may propose. 0 turns this off.</div>
            @if (fields()['adaptiveTestLimit']) { <div class="field-error">{{ fields()['adaptiveTestLimit'] }}</div> }
          </div>
        </div>
      </div>

      @if (savedAt()) { <div class="alert alert-ok">Scan configuration saved. The target is ready to scan.</div> }
      <div class="row">
        <button class="btn" [class.btn-primary]="!savedAt()" (click)="save()" [disabled]="busy()">{{ busy() ? 'Saving…' : 'Save selection' }}</button>
        <button class="btn" [class.btn-primary]="!!savedAt()" (click)="run()" [disabled]="!savedAt() || starting()">
          {{ starting() ? 'Starting scan…' : 'Run scan' }}
        </button>
        @if (!savedAt()) { <span class="muted small">Save the selection before running a scan.</span> }
      </div>
    } @else {
      <div class="card empty">Loading supported tests and tools…</div>
    }
  `,
})
export class ScanSetupComponent implements OnInit {
  private api = inject(Api);
  private router = inject(Router);

  id = input.required<string>(); // target id from the URL
  target = signal<Target | null>(null);
  catalog = signal<Catalog | null>(null);
  suggestion = signal<TestSuggestion | null>(null);
  savedAt = signal<string | undefined>(undefined);
  busy = signal(false);
  starting = signal(false);
  error = signal('');
  fields = signal<Record<string, string>>({});

  config: ScanConfig = {
    targetId: '', categories: [], tools: [],
    limits: { maxRequests: 50, timeoutSeconds: 30, adaptiveTestLimit: 3 },
    intensity: 'small',
  };

  /** this page's address, so Settings can send the user back */
  here = location.pathname;
  ui = CATEGORY_UI;
  brainMissing = signal(false);

  ngOnInit() {
    this.api.getBrainConfig().subscribe({ next: c => this.brainMissing.set(!c?.validated), error: () => {} });
    const id = this.id();
    this.config.targetId = id;
    const fail = (e: ApiError) => this.error.set(e.message);
    this.api.getTarget(id).subscribe({ next: t => this.target.set(t), error: fail });
    this.api.getCatalog().subscribe({ next: c => this.catalog.set(c), error: fail });
    this.api.getScanConfig(id).subscribe({
      next: c => { if (c) { this.config = this.inScope({ ...c, intensity: c.intensity ?? 'small' }); this.savedAt.set(c.savedAt); } },
      error: fail,
    });
    this.api.suggestTests(id).subscribe({ next: s => this.suggestion.set(s), error: () => {} });
  }

  toolNames(c: TestCategory): string {
    const tools = this.catalog()?.tools ?? [];
    return c.tools.map(id => tools.find(t => t.id === id)?.name ?? id).join(', ');
  }

  plannedTool(id: string) { return APP_CONFIG.plannedTools.includes(id); }
  /** planned when listed, or when every tool that runs it is planned */
  plannedCat(c: TestCategory) { return APP_CONFIG.plannedCategories.includes(c.id) || c.tools.every(t => this.plannedTool(t)); }

  /** drop planned categories and tools from a saved or suggested selection */
  private inScope(c: ScanConfig): ScanConfig {
    const cats = this.catalog()?.categories ?? [];
    return { ...c,
      categories: c.categories.filter(id => !APP_CONFIG.plannedCategories.includes(id)
        && !(cats.find(x => x.id === id) && this.plannedCat(cats.find(x => x.id === id)!))),
      tools: c.tools.filter(id => !this.plannedTool(id)) };
  }

  toggle(list: string[], value: string) {
    const i = list.indexOf(value);
    if (i >= 0) list.splice(i, 1); else list.push(value);
    this.savedAt.set(undefined); // the selection changed, so it must be saved again
  }

  applySuggestion() {
    const s = this.suggestion();
    if (!s) return;
    this.config = this.inScope({ ...this.config, categories: [...s.categories], tools: [...s.tools] });
    this.savedAt.set(undefined);
  }

  save() {
    this.error.set(''); this.fields.set({}); this.busy.set(true);
    this.api.saveScanConfig(this.config).subscribe({
      next: c => { this.config = c; this.savedAt.set(c.savedAt); this.busy.set(false); },
      error: (e: ApiError) => { this.busy.set(false); this.error.set(e.message); this.fields.set(e.fields ?? {}); },
    });
  }

  run() {
    this.error.set(''); this.starting.set(true);
    this.api.startScan(this.id()).subscribe({
      next: scan => this.router.navigate(['/scans', scan.id]),
      error: (e: ApiError) => { this.starting.set(false); this.error.set(e.message); window.scrollTo({ top: 0, behavior: 'smooth' }); },
    });
  }
}
