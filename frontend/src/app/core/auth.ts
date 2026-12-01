import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { tap } from 'rxjs/operators';
import { Injectable, inject, signal } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { Api } from './api';
import { Session, User } from './models';

const TOKEN_KEY = 'llm_inspector_token';
const USER_KEY = 'llm_inspector_user';

/** Remembers who is logged in. The token and user are kept in localStorage. */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private router = inject(Router);
  private api = inject(Api);
  readonly user = signal<User | null>(this.readUser());

  private readUser(): User | null {
    try {
      return localStorage.getItem(TOKEN_KEY) ? JSON.parse(localStorage.getItem(USER_KEY) || 'null') : null;
    } catch {
      return null;
    }
  }

  get token(): string | null { return localStorage.getItem(TOKEN_KEY); }

  startSession(session: Session) {
    localStorage.setItem(TOKEN_KEY, session.token);
    localStorage.setItem(USER_KEY, JSON.stringify(session.user));
    this.user.set(session.user);
  }

  logout() {
    this.api.logout().subscribe({ error: () => {} }); // ends the server session; the screen logs out either way
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    this.user.set(null);
    this.router.navigate(['/']);
  }
}

/** Route guard: pages behind it need a logged-in user (FR-02). */
export const authGuard: CanActivateFn = () => {
  const auth = inject(AuthService);
  return auth.user() ? true : inject(Router).createUrlTree(['/login']);
};

/** Adds the login token to every request sent to the backend. */
export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const auth = inject(AuthService);
  const token = auth.token;
  return next(token ? req.clone({ setHeaders: { Authorization: `Bearer ${token}` } }) : req).pipe(
    tap({ error: (e: HttpErrorResponse) => {
      // the server session ended (or never existed): back to the login page
      if (e.status === 401 && !req.url.includes('/auth/')) auth.logout();
    } }),
  );
};
