import { Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Target } from '../core/models';

/** The four steps a target goes through, shown at the top of each target page. */
@Component({
  selector: 'app-steps',
  imports: [RouterLink],
  template: `
    <div class="steps">
      <div class="step" [class.current]="current() === 1" [class.done]="!!target()">
        <b>1. Register target</b>
        @if (target(); as t) { <a [routerLink]="['/targets', t.id, 'edit']">Edit details</a> } @else { API details and authorization }
      </div>
      <div class="step" [class.current]="current() === 2" [class.done]="target()?.hasApprovedProfile">
        <b>2. Configure target</b>
        @if (target(); as t) { <a [routerLink]="['/targets', t.id, 'configure']">Context and profile</a> } @else { Context and profile }
      </div>
      <div class="step" [class.current]="current() === 3" [class.done]="target()?.hasScanConfig">
        <b>3. Select tests and tools</b>
        @if (target()?.hasApprovedProfile) { <a [routerLink]="['/targets', target()!.id, 'scan-setup']">Categories, tools, limits</a> } @else { Categories, tools, limits }
      </div>
      <div class="step" [class.current]="current() === 4">
        <b>4. Run scan</b> Execute and watch progress
      </div>
    </div>
  `,
})
export class StepsComponent {
  current = input.required<number>();
  target = input<Target | null>(null);
}
