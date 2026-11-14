import { Routes } from '@angular/router';
import { authGuard } from './core/auth';
import { LandingComponent } from './pages/landing.component';
import { LoginComponent } from './pages/login.component';
import { RegisterComponent } from './pages/register.component';
import { ReportComponent } from './pages/report.component';
import { ScanRunComponent } from './pages/scan-run.component';
import { ScanSetupComponent } from './pages/scan-setup.component';
import { ScansComponent } from './pages/scans.component';
import { SettingsComponent } from './pages/settings.component';
import { TargetConfigureComponent } from './pages/target-configure.component';
import { TargetFormComponent } from './pages/target-form.component';
import { TargetsComponent } from './pages/targets.component';
import { VerifyEmailComponent } from './pages/verify-email.component';

// One route per screen. Everything except login and register needs a logged-in user.
export const routes: Routes = [
  { path: '', pathMatch: 'full', component: LandingComponent },
  { path: 'login', component: LoginComponent },
  { path: 'register', component: RegisterComponent },                                   // UC-01
  { path: 'verify-email', component: VerifyEmailComponent },
  { path: 'targets', component: TargetsComponent, canActivate: [authGuard] },
  { path: 'targets/new', component: TargetFormComponent, canActivate: [authGuard] },    // UC-02
  { path: 'targets/:id/edit', component: TargetFormComponent, canActivate: [authGuard] },
  { path: 'targets/:id/configure', component: TargetConfigureComponent, canActivate: [authGuard] }, // UC-03
  { path: 'targets/:id/scan-setup', component: ScanSetupComponent, canActivate: [authGuard] },      // UC-04
  { path: 'scans', component: ScansComponent, canActivate: [authGuard] },               // UC-06 (history)
  { path: 'scans/:id', component: ScanRunComponent, canActivate: [authGuard] },         // UC-05
  { path: 'scans/:id/report', component: ReportComponent, canActivate: [authGuard] },   // UC-06, UC-07
  { path: 'settings', component: SettingsComponent, canActivate: [authGuard] },
  { path: '**', redirectTo: '' },
];
