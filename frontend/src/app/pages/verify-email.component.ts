import { Component, OnInit, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, ApiError } from '../core/api';
import { ThemeToggleComponent } from '../core/theme';

/**
 * Email verification: after registering, the user types the 6-digit code that
 * was emailed to them. The account cannot log in until the email is verified.
 *
 * The page is also opened straight from the email ("Open LLM Inspector"), which
 * may be a different browser from the one that registered. That link carries
 * ?email=...&code=..., so both fields are filled in here. If a link without an
 * email is used, the user is asked for it instead of the request failing with
 * "No account was found for this email".
 *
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
          @if (address()) {
            <p class="sub" style="margin-bottom:18px">We sent a 6-digit code to <b>{{ address() }}</b>. Enter it below to activate your account.</p>
          } @else {
            <p class="sub" style="margin-bottom:18px">Enter the email address you registered with and the 6-digit code we sent you.</p>
          }

          @if (demoCode()) {
            <div class="alert alert-info">
              Email is not set up here, so your code is shown instead: <b>{{ demoCode() }}</b>.
              <a href="" (click)="useDemoCode($event)">Use this code</a>
            </div>
          }
          @if (error()) { <div class="alert alert-error">{{ error() }}</div> }
          @if (resent()) { <div class="alert alert-ok">A new code has been sent.</div> }

          <form (ngSubmit)="submit()">
            @if (!(email() ?? '')) {
              <div class="field">
                <label for="email">Email address</label>
                <input id="email" type="email" name="email" [(ngModel)]="typedEmail" autocomplete="email"
                       placeholder="you@example.com">
              </div>
            }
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
export class VerifyEmailComponent implements OnInit {
  private api = inject(Api);

  email = input<string>(''); // from the URL: /verify-email?email=...
  /** from the URL: /verify-email?code=... , set by the link in the verification email */
  linkCode = input<string>('', { alias: 'code' });
  /** typed on this page when the link carried no email (e.g. an older email) */
  typedEmail = '';
  code = '';
  /** Only set in demo data mode, passed along by the register or login page. */
  demoCode = signal<string>(inject(Router).getCurrentNavigation()?.extras.state?.['demoCode'] ?? history.state?.demoCode ?? '');
  busy = signal(false);
  verified = signal(false);
  resent = signal(false);
  error = signal('');

  ngOnInit() {
    // a query param that is not in the URL arrives as undefined, not as the default above
    const fromLink = (this.linkCode() ?? '').trim();
    if (/^\d{6}$/.test(fromLink)) this.code = fromLink;
  }

  /** the address to verify: from the link, or typed on this page */
  address(): string { return ((this.email() ?? '') || this.typedEmail).trim(); }

  useDemoCode(event: Event) { event.preventDefault(); this.code = this.demoCode(); }

  submit() {
    this.error.set(''); this.resent.set(false);
    if (!this.address()) { this.error.set('Enter the email address you registered with.'); return; }
    if (!/^\d{6}$/.test(this.code.trim())) { this.error.set('Enter the 6-digit code.'); return; }
    this.busy.set(true);
    this.api.verifyEmail(this.address(), this.code.trim()).subscribe({
      next: () => { this.busy.set(false); this.verified.set(true); },
      error: (e: ApiError) => { this.busy.set(false); this.error.set(e.message); },
    });
  }

  resend(event: Event) {
    event.preventDefault();
    this.error.set('');
    if (!this.address()) { this.error.set('Enter the email address you registered with.'); return; }
    this.api.resendVerification(this.address()).subscribe({
      next: r => { this.resent.set(true); this.demoCode.set(r.demoCode ?? ''); this.code = ''; },
      error: (e: ApiError) => this.error.set(e.message),
    });
  }
}
