import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { APP_CONFIG } from '../core/config';
import { EXAMPLE_ACCOUNT } from '../core/examples';
import { ThemeToggleComponent } from '../core/theme';

/** UC-01 Register User: name, email, password -> account created (FR-01). */
@Component({
  selector: 'app-register',
  imports: [FormsModule, RouterLink, ThemeToggleComponent],
  template: `
    <div class="auth-page">
      <div class="corner"><app-theme-toggle /></div>
      <div class="card auth-card">
        <a class="brand" routerLink="/"><img class="brand-mark" src="mascot.png" alt=""> LLM Inspector</a>
        <h1>Create your account</h1>
        <p class="sub" style="margin-bottom:18px">Register to add target LLMs and run security scans.</p>

        @if (created()) {
          <img class="art art-md" style="margin:0 auto 12px" src="mascot-wave.jpg" alt="">
          <div class="alert alert-ok">Account created. You can now log in.</div>
          <a class="btn btn-primary btn-block" style="text-align:center" routerLink="/login">Go to login</a>
        } @else {
          @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
          <form (ngSubmit)="submit()">
            <div class="field" [class.invalid]="fields()['name']">
              <label for="name">Full name</label>
              <input id="name" type="text" name="name" [(ngModel)]="name" autocomplete="name">
              @if (fields()['name']) { <div class="field-error">{{ fields()['name'] }}</div> }
            </div>
            <div class="field" [class.invalid]="fields()['email']">
              <label for="email">Email</label>
              <input id="email" type="email" name="email" [(ngModel)]="email" autocomplete="email">
              @if (fields()['email']) { <div class="field-error">{{ fields()['email'] }}</div> }
            </div>
            <div class="field" [class.invalid]="fields()['password']">
              <label for="password">Password</label>
              <input id="password" type="password" name="password" [(ngModel)]="password" autocomplete="new-password">
              <div class="hint">At least 8 characters.</div>
              @if (fields()['password']) { <div class="field-error">{{ fields()['password'] }}</div> }
            </div>
            <div class="field" [class.invalid]="fields()['confirm']">
              <label for="confirm">Confirm password</label>
              <input id="confirm" type="password" name="confirm" [(ngModel)]="confirm" autocomplete="new-password">
              @if (fields()['confirm']) { <div class="field-error">{{ fields()['confirm'] }}</div> }
            </div>
            <button class="btn btn-primary btn-block" [disabled]="busy()">
              {{ busy() ? 'Creating account…' : 'Create account' }}
            </button>
          </form>
          @if (examples) {
            <button type="button" class="btn btn-small btn-example btn-block" style="margin-top:10px" (click)="fillExample()">Fill example details</button>
          }
          <p class="small muted" style="margin:14px 0 0">Already registered? <a routerLink="/login">Log in</a></p>
        }
      </div>
    </div>
  `,
})
export class RegisterComponent {
  private api = inject(Api);
  private router = inject(Router);

  examples = APP_CONFIG.showExampleButtons;
  name = ''; email = ''; password = ''; confirm = '';
  busy = signal(false);
  created = signal(false);
  error = signal('');
  fields = signal<Record<string, string>>({});

  fillExample() {
    this.name = EXAMPLE_ACCOUNT.name; this.email = EXAMPLE_ACCOUNT.email;
    this.password = this.confirm = EXAMPLE_ACCOUNT.password;
  }

  submit() {
    this.error.set('');
    if (this.password !== this.confirm) {
      this.fields.set({ confirm: 'The two passwords do not match.' });
      return;
    }
    this.fields.set({});
    this.busy.set(true);
    this.api.register(this.name, this.email, this.password).subscribe({
      next: () => { this.busy.set(false); this.created.set(true); },
      error: (e: ApiError) => { this.busy.set(false); this.error.set(e.message); this.fields.set(e.fields ?? {}); },
    });
  }
}
