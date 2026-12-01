import { Component, inject } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { AuthService } from './core/auth';
import { APP_CONFIG } from './core/config';
import { ThemeService, ThemeToggleComponent } from './core/theme';

/** The frame around every screen: sidebar when logged in, plain page otherwise. */
@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, ThemeToggleComponent],
  template: `
    @if (auth.user(); as user) {
      <div class="shell">
        <aside class="sidebar">
          <div class="brand"><img class="brand-mark" src="mascot.png" alt=""> LLM Inspector</div>
          <nav>
            <a routerLink="/targets" routerLinkActive="active">Targets</a>
            <a routerLink="/scans" routerLinkActive="active">Scans &amp; reports</a>
            <a routerLink="/settings" routerLinkActive="active">Settings</a>
          </nav>
          <div class="sidebar-foot">
            <div class="demo-note">{{ mock ? 'Demo data mode' : 'Connected to real backend' }}</div>
            <div><app-theme-toggle /></div>
            <div class="user-name">{{ user.name }}</div>
            <div class="user-email">{{ user.email }}</div>
            <button class="btn btn-small" (click)="auth.logout()">Log out</button>
          </div>
        </aside>
        <main class="content"><router-outlet /></main>
      </div>
    } @else {
      <router-outlet />
    }
  `,
})
export class AppComponent {
  auth = inject(AuthService);
  theme = inject(ThemeService); // created here so the saved theme is applied on every page
  mock = APP_CONFIG.useMockApi;
}
