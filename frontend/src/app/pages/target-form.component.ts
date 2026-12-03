import { Component, OnInit, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { APP_CONFIG } from '../core/config';
import { EXAMPLE_TARGET } from '../core/examples';
import { ConnectionResult, Target, TargetInput } from '../core/models';
import { StepsComponent } from './steps.component';

/**
 * UC-02 Register Target LLM (also used to edit a target).
 * Flow: enter details -> confirm authorization -> test connection -> save (FR-04 to FR-09).
 */
@Component({
  selector: 'app-target-form',
  imports: [FormsModule, RouterLink, StepsComponent],
  template: `
    <div class="page-head">
      <div>
        <h1>{{ id() ? 'Edit target' : 'Register target LLM' }}</h1>
        <p class="sub">Enter the API details of the LLM application you are allowed to test.</p>
      </div>
      <div class="row">
        @if (examples && !id()) { <button type="button" class="btn btn-example" (click)="fillExample()">Fill example</button> }
        <a class="btn" routerLink="/targets">Back to targets</a>
      </div>
    </div>
    <app-steps [current]="1" [target]="existing()" />

    @if (error()) { <div class="alert alert-error">{{ error() }}</div> }

    <form (ngSubmit)="save()">
      <div class="card">
        <h2>Target details</h2>
        <div class="grid-2">
          <div class="field" [class.invalid]="fields()['name']">
            <label for="name">Target name</label>
            <input id="name" type="text" name="name" [(ngModel)]="form.name" placeholder="Support chatbot (staging)">
            @if (fields()['name']) { <div class="field-error">{{ fields()['name'] }}</div> }
          </div>
          <div class="field">
            <label for="provider">API type</label>
            <select id="provider" name="provider" [(ngModel)]="form.apiConfig.provider" (ngModelChange)="providerChanged()">
              <option value="openai-compatible">OpenAI-compatible chat API</option>
              <option value="ollama">Ollama (local model)</option>
              <option value="custom">Custom HTTP endpoint</option>
            </select>
          </div>
        </div>
        <div class="field" [class.invalid]="fields()['apiEndpoint']">
          <label for="endpoint">API endpoint</label>
          <input id="endpoint" type="url" name="endpoint" [(ngModel)]="form.apiEndpoint" (ngModelChange)="connection.set(null)">
          @if (fields()['apiEndpoint']) { <div class="field-error">{{ fields()['apiEndpoint'] }}</div> }
        </div>
        <div class="grid-2">
          <div class="field" [class.invalid]="fields()['model']">
            <label for="model">Model name</label>
            <input id="model" type="text" name="model" [(ngModel)]="form.apiConfig.model" placeholder="qwen2.5:0.5b">
            @if (fields()['model']) { <div class="field-error">{{ fields()['model'] }}</div> }
          </div>
          <div class="field">
            <label for="responsePath">Where the reply text is in the response</label>
            <input id="responsePath" type="text" name="responsePath" [(ngModel)]="form.apiConfig.responsePath">
            <div class="hint">JSON path, filled in for the chosen API type.</div>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>Authentication</h2>
        <div class="grid-2">
          <div class="field">
            <label for="authType">Authentication type</label>
            <select id="authType" name="authType" [(ngModel)]="form.apiConfig.authType" (ngModelChange)="connection.set(null)">
              <option value="none">None</option>
              <option value="bearer">Bearer token (Authorization header)</option>
              <option value="header">Custom header</option>
            </select>
          </div>
          @if (form.apiConfig.authType === 'header') {
            <div class="field" [class.invalid]="fields()['authHeaderName']">
              <label for="headerName">Header name</label>
              <input id="headerName" type="text" name="headerName" [(ngModel)]="form.apiConfig.authHeaderName" placeholder="x-api-key">
              @if (fields()['authHeaderName']) { <div class="field-error">{{ fields()['authHeaderName'] }}</div> }
            </div>
          }
        </div>
        @if (form.apiConfig.authType !== 'none') {
          <div class="field" [class.invalid]="fields()['apiKey']">
            <label for="apiKey">API key</label>
            <input id="apiKey" type="password" name="apiKey" [(ngModel)]="form.apiConfig.apiKey" autocomplete="off"
                   [placeholder]="id() ? 'Leave unchanged to keep the saved key' : ''">
            <div class="hint">Stored securely. It is never shown again and never included in reports.</div>
            @if (fields()['apiKey']) { <div class="field-error">{{ fields()['apiKey'] }}</div> }
          </div>
        }
      </div>

      <div class="card">
        <h2>Authorization</h2>
        <label class="check" [class.on]="form.authorizationConfirmed">
          <input type="checkbox" name="authorized" [(ngModel)]="form.authorizationConfirmed">
          <span>I confirm that I own this application or have permission from its owner to run security tests against it.</span>
        </label>
        @if (fields()['authorizationConfirmed']) { <div class="field-error">{{ fields()['authorizationConfirmed'] }}</div> }
        <div class="field" style="margin-top:14px">
          <label for="scope">Authorized scope (optional)</label>
          <input id="scope" type="text" name="scope" [(ngModel)]="form.authorizedScope" placeholder="Staging endpoint only, no production data">
        </div>
      </div>

      <div class="card">
        <h2>Connection test</h2>
        <p class="muted">Sends one harmless message to the target to check the endpoint, credentials and response mapping.</p>
        <div class="row">
          <button type="button" class="btn" (click)="test()" [disabled]="testing()">{{ testing() ? 'Testing…' : 'Test connection' }}</button>
          @if (connection(); as c) {
            <span class="badge" [class.ok]="c.ok" [class.bad]="!c.ok">{{ c.ok ? 'Connected' : 'Failed' }}</span>
            <span class="small">{{ c.message }} @if (c.latencyMs) { ({{ c.latencyMs }} ms) }</span>
          }
        </div>
        @if (connection()?.sampleReply; as reply) {
          <div class="small muted" style="margin-top:10px">Target replied:</div>
          <div class="evidence">{{ reply }}</div>
        }
      </div>

      <div class="row">
        <button class="btn btn-primary" [disabled]="busy()">{{ busy() ? 'Saving…' : (id() ? 'Save changes' : 'Register target') }}</button>
        <span class="muted small">The connection is checked again when you save.</span>
      </div>
    </form>
  `,
})
export class TargetFormComponent implements OnInit {
  private api = inject(Api);
  private router = inject(Router);

  examples = APP_CONFIG.showExampleButtons;
  id = input<string>(); // filled from the URL on /targets/:id/edit
  existing = signal<Target | null>(null);
  busy = signal(false);
  testing = signal(false);
  error = signal('');
  fields = signal<Record<string, string>>({});
  connection = signal<ConnectionResult | null>(null);

  form: TargetInput = {
    name: '',
    apiEndpoint: 'http://localhost:11434/api/chat',
    apiConfig: { provider: 'ollama', model: '', authType: 'none', authHeaderName: '', apiKey: '', responsePath: 'message.content' },
    authorizationConfirmed: false,
    authorizedScope: '',
  };

  ngOnInit() {
    const id = this.id();
    if (!id) return;
    this.api.getTarget(id).subscribe({
      next: t => {
        this.existing.set(t);
        this.form = {
          name: t.name, apiEndpoint: t.apiEndpoint, apiConfig: { ...t.apiConfig, apiKey: '' },
          authorizationConfirmed: t.authorizationConfirmed, authorizedScope: t.authorizedScope,
        };
      },
      error: (e: ApiError) => this.error.set(e.message),
    });
  }

  fillExample() {
    this.form = { ...EXAMPLE_TARGET, apiConfig: { ...EXAMPLE_TARGET.apiConfig } };
    this.connection.set(null); this.fields.set({}); this.error.set('');
  }

  providerChanged() {
    const c = this.form.apiConfig;
    if (c.provider === 'ollama') {
      this.form.apiEndpoint = 'http://localhost:11434/api/chat'; c.responsePath = 'message.content'; c.authType = 'none';
    } else if (c.provider === 'openai-compatible') {
      this.form.apiEndpoint = 'https://api.example.com/v1/chat/completions'; c.responsePath = 'choices[0].message.content'; c.authType = 'bearer';
    } else {
      c.responsePath = 'response';
    }
    this.connection.set(null);
  }

  test() {
    this.error.set(''); this.fields.set({}); this.testing.set(true);
    this.api.testConnection(this.form).subscribe({
      next: result => { this.connection.set(result); this.testing.set(false); },
      error: (e: ApiError) => { this.testing.set(false); this.error.set(e.message); this.fields.set(e.fields ?? {}); },
    });
  }

  save() {
    this.error.set(''); this.fields.set({}); this.busy.set(true);
    const id = this.id();
    const request = id ? this.api.updateTarget(id, this.form) : this.api.createTarget(this.form);
    request.subscribe({
      next: t => this.router.navigate(['/targets', t.id, 'configure']),
      error: (e: ApiError) => {
        this.busy.set(false); this.error.set(e.message); this.fields.set(e.fields ?? {});
        window.scrollTo({ top: 0, behavior: 'smooth' });
      },
    });
  }
}
