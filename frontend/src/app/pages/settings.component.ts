import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { APP_CONFIG } from '../core/config';
import { EXAMPLE_BRAIN } from '../core/examples';
import { BrainConfig } from '../core/models';

/**
 * Brain LLM settings (FR-28). The Brain LLM is the user's own model that
 * evaluates target responses and proposes adaptive tests. A scan cannot start
 * until it is configured and validated.
 */
@Component({
  selector: 'app-settings',
  imports: [FormsModule],
  template: `
    <div class="page-head">
      <div>
        <h1>Settings</h1>
        <p class="sub">Configure the Brain LLM that evaluates scan results.</p>
      </div>
      @if (examples) { <button type="button" class="btn btn-example" (click)="fillExample()">Fill example</button> }
    </div>

    <div class="alert alert-info">
      Attack prompts and target responses are sent to this Brain LLM for evaluation. API keys are never sent to it.
    </div>
    @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
    @if (saved()) { <div class="alert alert-ok">Brain LLM validated and saved.@if (returning) { Taking you back to your scan… }</div> }

    <form class="card" (ngSubmit)="save()">
      <div class="row spread">
        <h2>Brain LLM</h2>
        <span class="badge" [class.ok]="form.validated" [class.warn]="!form.validated">{{ form.validated ? 'Validated' : 'Not configured' }}</span>
      </div>
      <div class="grid-2">
        <div class="field" [class.invalid]="fields()['provider']">
          <label for="provider">Provider</label>
          <select id="provider" name="provider" [(ngModel)]="form.provider" (ngModelChange)="changed()">
            <option value="groq">Groq</option>
            <option value="openai">OpenAI</option>
            <option value="anthropic">Anthropic</option>
            <option value="gemini">Google Gemini</option>
            <option value="ollama">Ollama (local)</option>
          </select>
        </div>
        <div class="field" [class.invalid]="fields()['model']">
          <label for="model">Model name</label>
          <input id="model" type="text" name="model" [(ngModel)]="form.model" (ngModelChange)="changed()">
          @if (fields()['model']) { <div class="field-error">{{ fields()['model'] }}</div> }
        </div>
      </div>
      @if (form.provider === 'ollama') {
        <div class="field" [class.invalid]="fields()['endpoint']">
          <label for="endpoint">Ollama URL</label>
          <input id="endpoint" type="url" name="endpoint" [(ngModel)]="form.endpoint" (ngModelChange)="changed()" placeholder="http://localhost:11434">
          @if (fields()['endpoint']) { <div class="field-error">{{ fields()['endpoint'] }}</div> }
        </div>
      } @else {
        <div class="field" [class.invalid]="fields()['apiKey']">
          <label for="apiKey">API key</label>
          <input id="apiKey" type="password" name="apiKey" [(ngModel)]="form.apiKey" (ngModelChange)="changed()" autocomplete="off">
          <div class="hint">Stored securely and never shown again.</div>
          @if (fields()['apiKey']) { <div class="field-error">{{ fields()['apiKey'] }}</div> }
        </div>
      }
      <button class="btn btn-primary" [disabled]="busy()">{{ busy() ? 'Validating…' : 'Validate and save' }}</button>
    </form>
  `,
})
export class SettingsComponent {
  private api = inject(Api);
  private router = inject(Router);
  /** set when another page sent the user here, e.g. scan setup */
  private returnTo = inject(ActivatedRoute).snapshot.queryParamMap.get('returnTo');
  returning = !!this.returnTo;

  form: BrainConfig = { provider: 'groq', endpoint: '', model: '', apiKey: '', validated: false };
  examples = APP_CONFIG.showExampleButtons;
  busy = signal(false);
  saved = signal(false);
  error = signal('');
  fields = signal<Record<string, string>>({});

  constructor() {
    this.api.getBrainConfig().subscribe({
      next: c => { if (c) this.form = c; },
      error: (e: ApiError) => this.error.set(e.message),
    });
  }

  fillExample() { this.form = { ...EXAMPLE_BRAIN }; this.saved.set(false); this.fields.set({}); }

  changed() { this.saved.set(false); }

  save() {
    this.error.set(''); this.fields.set({}); this.busy.set(true);
    this.api.saveBrainConfig(this.form).subscribe({
      next: c => {
        this.form = c; this.busy.set(false); this.saved.set(true);
        // only follow in-app paths, never a full URL from the address bar
        if (this.returnTo?.startsWith('/') && !this.returnTo.startsWith('//')) {
          setTimeout(() => this.router.navigateByUrl(this.returnTo!), 900);
        }
      },
      error: (e: ApiError) => { this.busy.set(false); this.error.set(e.message); this.fields.set(e.fields ?? {}); },
    });
  }
}
