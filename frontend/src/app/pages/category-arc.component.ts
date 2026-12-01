import { Component, OnDestroy, OnInit, computed, signal } from '@angular/core';
import { CATALOG, CATEGORY_UI } from '../core/catalog';
import { IconComponent } from '../core/icon';

/**
 * The vulnerability categories as cards fanned out on an arc, like a wheel.
 * The wheel turns by itself; arrows, a click on a card or the arrow keys turn it too.
 */
@Component({
  selector: 'app-category-arc',
  imports: [IconComponent],
  template: `
    <div class="arc" tabindex="0" aria-roledescription="carousel" aria-label="Vulnerability categories"
         (mouseenter)="paused = true" (mouseleave)="paused = false"
         (focusin)="paused = true" (focusout)="paused = false"
         (keydown.arrowleft)="step(-1)" (keydown.arrowright)="step(1)">
      <div class="arc-wheel">
        @for (c of categories; track c.id; let i = $index) {
          <button type="button" class="arc-card" [class.active]="i === active()"
                  [style.--o]="offset(i)" [style.--tint]="tints[i % tints.length]"
                  [attr.aria-hidden]="hidden(i)" [attr.tabindex]="hidden(i) ? -1 : 0"
                  (click)="active.set(i)">
            <span class="row" style="justify-content:space-between"><app-icon [name]="ui[c.id]?.icon ?? 'info'" [size]="26" /><span class="arc-id">{{ c.id }}</span></span>
            <b>{{ c.name }}</b>
            <span class="arc-sev">{{ c.severity }} severity</span>
          </button>
        }
      </div>
      <button type="button" class="arc-nav prev" (click)="step(-1)" aria-label="Previous category">‹</button>
      <button type="button" class="arc-nav next" (click)="step(1)" aria-label="Next category">›</button>
    </div>

    @if (current(); as c) {
      <div class="arc-detail" aria-live="polite">
        <h3>{{ c.name }}</h3>
        <p>{{ c.description }}</p>
        <span class="muted small">Tested with {{ c.tools.join(', ') }}</span>
      </div>
    }
  `,
})
export class CategoryArcComponent implements OnInit, OnDestroy {
  categories = CATALOG.categories;
  ui = CATEGORY_UI;
  tints = ['#a5ffd6', '#d9c6ff', '#b8f3ff', '#ffe3a8', '#ffc9d9', '#c8f7a8'];
  active = signal(0);
  current = computed(() => this.categories[this.active()]);
  paused = false;
  private timer?: ReturnType<typeof setInterval>;

  ngOnInit() {
    // turn by itself, unless the user asked their system for less motion
    if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
      this.timer = setInterval(() => { if (!this.paused) this.step(1); }, 2800);
    }
  }

  ngOnDestroy() { clearInterval(this.timer); }

  step(direction: number) {
    const n = this.categories.length;
    this.active.set((this.active() + direction + n) % n);
  }

  /** Position on the wheel relative to the front card, wrapped to -n/2 … n/2. */
  offset(i: number): number {
    const n = this.categories.length;
    let o = (i - this.active() + n) % n;
    if (o > n / 2) o -= n;
    return o;
  }

  hidden(i: number) { return Math.abs(this.offset(i)) > 3; }
}
