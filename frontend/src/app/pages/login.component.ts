import { Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { AuthService } from '../core/auth';
import { APP_CONFIG } from '../core/config';
import { EXAMPLE_ACCOUNT } from '../core/examples';
import { ThemeToggleComponent } from '../core/theme';

/** Login (FR-02): only registered users reach their targets, scans and reports. */
@Component({
  selector: 'app-login',
  imports: [FormsModule, RouterLink, ThemeToggleComponent],
  template: `
    <div class="auth-page">
      <div class="corner"><app-theme-toggle /></div>
      <div class="card auth-card">
        <a class="brand" routerLink="/"><img class="brand-mark" src="mascot.png" alt=""> LLM Inspector</a>
        <h1>Log in</h1>
        <p class="sub" style="margin-bottom:18px">Security testing for LLM applications.</p>
        @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
        <form (ngSubmit)="submit()">
          <div class="field">
            <label for="email">Email</label>
            <input id="email" type="email" name="email" [(ngModel)]="email" autocomplete="email">
          </div>
          <div class="field">
            <label for="password">Password</label>
            <input id="password" type="password" name="password" [(ngModel)]="password" autocomplete="current-password">
          </div>
          <button class="btn btn-primary btn-block" [disabled]="busy()">{{ busy() ? 'Logging in…' : 'Log in' }}</button>
        </form>
        @if (examples) {
          <button type="button" class="btn btn-small btn-example btn-block" style="margin-top:10px" (click)="fillExample()">Fill example account</button>
        }
        <p class="small muted" style="margin:14px 0 0">New here? <a routerLink="/register">Create an account</a></p>
      </div>
    </div>
  `,
})
export class LoginComponent {
  private api = inject(Api);
  private auth = inject(AuthService);
  private router = inject(Router);

  examples = APP_CONFIG.showExampleButtons;
  email = ''; password = '';
  busy = signal(false);
  error = signal('');

  constructor() {
    if (this.auth.user()) this.router.navigate(['/targets']);
  }

  fillExample() { this.email = EXAMPLE_ACCOUNT.email; this.password = EXAMPLE_ACCOUNT.password; }

  submit() {
    if (!this.email || !this.password) { this.error.set('Enter your email and password.'); return; }
    this.error.set('');
    this.busy.set(true);
    this.api.login(this.email, this.password).subscribe({
      next: session => { this.auth.startSession(session); this.router.navigate(['/targets']); },
      error: (e: ApiError) => {
        this.busy.set(false);
        if (e.fields?.['emailUnverified']) {
          // the account exists but its email is not verified yet
          this.router.navigate(['/verify-email'], { queryParams: { email: this.email }, state: { demoCode: e.fields['demoCode'] } });
          return;
        }
        this.error.set(e.message);
      },
    });
  }
}
