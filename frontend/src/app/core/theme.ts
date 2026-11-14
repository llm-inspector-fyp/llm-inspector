import { Component, Injectable, inject, signal } from '@angular/core';

const THEME_KEY = 'llm_inspector_theme';
type Theme = 'light' | 'dark';

/** Light / dark mode. The choice is remembered in the browser. */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  readonly theme = signal<Theme>(localStorage.getItem(THEME_KEY) === 'dark' ? 'dark' : 'light');

  constructor() { this.apply(); }

  toggle() {
    this.theme.set(this.theme() === 'dark' ? 'light' : 'dark');
    localStorage.setItem(THEME_KEY, this.theme());
    this.apply();
  }

  /** styles.css switches its colour variables on <html data-theme="dark">. */
  private apply() { document.documentElement.dataset['theme'] = this.theme(); }
}

/** The button that switches between light and dark mode. */
@Component({
  selector: 'app-theme-toggle',
  template: `
    <button type="button" class="btn btn-small" (click)="theme.toggle()">
      {{ theme.theme() === 'dark' ? '☀ Light mode' : '☾ Dark mode' }}
    </button>
  `,
})
export class ThemeToggleComponent {
  theme = inject(ThemeService);
}
