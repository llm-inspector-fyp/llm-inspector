import { Component, inject } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { AuthService } from '../core/auth';
import { ThemeToggleComponent } from '../core/theme';

/** Public landing page shown at "/" before login. */
@Component({
  selector: 'app-landing',
  imports: [RouterLink, ThemeToggleComponent],
  template: `
    <div class="landing">
      <header class="landing-nav">
        <div class="brand"><img class="brand-mark" src="mascot.png" alt=""> LLM Inspector</div>
        <div class="row">
          <app-theme-toggle />
          <a routerLink="/login">Login</a>
          <a class="btn btn-primary" routerLink="/register">Register</a>
        </div>
      </header>

      <section class="hero">
        <div>
          <div class="kicker">LLM vulnerability scanner</div>
          <h1>A closer look. <span>A safer AI.</span></h1>
          <p>Explore the weak spots in your language models with LLM Inspector.</p>
          <div class="row">
            <a class="btn btn-primary" routerLink="/register">Get started</a>
            <a routerLink="/login" style="font-weight:600">Login</a>
          </div>
        </div>
        <img class="hero-logo only-light" src="logo-light.jpg" alt="LLM Inspector logo: a brain in an inspector's cap holding a magnifying glass">
        <img class="hero-logo only-dark" src="logo-dark.jpg" alt="LLM Inspector logo: a brain in an inspector's cap holding a magnifying glass">
      </section>

      <section class="feature-grid">
        <div class="feature">
          <div class="no">01</div>
          <h3>Prompt injection</h3>
          <p>Explore how prompts can change model behavior.</p>
        </div>
        <div class="feature">
          <div class="no">02</div>
          <h3>Data exposure</h3>
          <p>Investigate unintended information disclosure.</p>
        </div>
        <div class="feature">
          <div class="no">03</div>
          <h3>Safer responses</h3>
          <p>Understand risks in model-generated output.</p>
        </div>
      </section>

      <section class="how">
        <h2>How it works</h2>
        <ol>
          <li><b>Register</b><br>Create your account.</li>
          <li><b>Add a target</b><br>Enter your LLM's API details and confirm you may test it.</li>
          <li><b>Describe it</b><br>Review the profile the Context Agent writes.</li>
          <li><b>Choose tests</b><br>Pick categories and tools: Garak, promptfoo, PyRIT.</li>
          <li><b>Run the scan</b><br>Watch progress and read the vulnerability report.</li>
        </ol>
      </section>

      <footer class="landing-foot">
        LLM Inspector · Final Year Project · FAST-NUCES Chiniot-Faisalabad Campus
      </footer>
    </div>
  `,
})
export class LandingComponent {
  constructor() {
    // a logged-in user goes straight to their targets
    if (inject(AuthService).user()) inject(Router).navigate(['/targets']);
  }
}
