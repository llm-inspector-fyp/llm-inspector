import { Component, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { ThemeToggleComponent } from '../core/theme';

/**
 * Email verification: after registering, the user types the 6-digit code that
 * was emailed to them. The account cannot log in until the email is verified.
 * In demo data mode no email is sent, so the code is shown on this page.
 */
@Component({
  selector: 'app-verify-email',
  imports: [FormsModule, RouterLink, ThemeToggleComponent],
  template: `
    <div class="auth-page">
      <div class="corner"><app-theme-toggle /></div>
      <div class="card auth-card">
        <a class="brand" routerLink="/"><img class="brand-mark" src="mascot.png" alt=""> LLM Inspector</a>
        @if (verified()) {
          <img class="art art-md" style="margin:0 auto 12px" src="mascot-clear.jpg" alt="">
          <div class="alert alert-ok">Email verified. Your account is ready.</div>
          <a class="btn btn-primary btn-block" style="text-align:center" routerLink="/login">Go to login</a>
        } @else {
          <h1>Verify your email</h1>
          <p class="sub" style="margin-bottom:18px">We sent a 6-digit code to <b>{{ email() || 'your email' }}</b>. Enter it below to activate your account.</p>

          @if (demoCode()) {
            <div class="alert alert-info">
              Email is not set up here, so your code is shown instead: <b>{{ demoCode() }}</b>.
              <a href="" (click)="useDemoCode($event)">Use this code</a>
            </div>
          }
          @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
          @if (resent()) { <div class="alert alert-ok">A new code has been sent.</div> }

          <form (ngSubmit)="submit()">
            <div class="field" [class.invalid]="!!error()">
              <label for="code">Verification code</label>
              <input id="code" type="text" name="code" [(ngModel)]="code" inputmode="numeric" maxlength="6"
                     autocomplete="one-time-code" placeholder="6 digits" style="letter-spacing:.3em;font-size:18px">
            </div>
            <button class="btn btn-primary btn-block" [disabled]="busy()">{{ busy() ? 'Checking…' : 'Verify email' }}</button>
          </form>
          <p class="small muted" style="margin:14px 0 0">
            Did not get it? <a href="" (click)="resend($event)">Send a new code</a> · <a routerLink="/register">Use a different email</a>
          </p>
        }
      </div>
    </div>
  `,
})
export class VerifyEmailComponent {
  private api = inject(Api);

  email = input<string>(''); // from the URL: /verify-email?email=...
  code = '';
  /** Only set in demo data mode, passed along by the register or login page. */
  demoCode = signal<string>(inject(Router).getCurrentNavigation()?.extras.state?.['demoCode'] ?? history.state?.demoCode ?? '');
  busy = signal(false);
  verified = signal(false);
  resent = signal(false);
  error = signal('');

  useDemoCode(event: Event) { event.preventDefault(); this.code = this.demoCode(); }

  submit() {
    this.error.set(''); this.resent.set(false);
    if (!/^\d{6}$/.test(this.code.trim())) { this.error.set('Enter the 6-digit code.'); return; }
    this.busy.set(true);
    this.api.verifyEmail(this.email(), this.code.trim()).subscribe({
      next: () => { this.busy.set(false); this.verified.set(true); },
      error: (e: ApiError) => { this.busy.set(false); this.error.set(e.message); },
    });
  }

  resend(event: Event) {
    event.preventDefault();
    this.error.set('');
    this.api.resendVerification(this.email()).subscribe({
      next: r => { this.resent.set(true); this.demoCode.set(r.demoCode ?? ''); this.code = ''; },
      error: (e: ApiError) => this.error.set(e.message),
    });
  }
}
