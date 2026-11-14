import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { ApplicationConfig, provideZoneChangeDetection } from '@angular/core';
import { provideRouter, withComponentInputBinding } from '@angular/router';
import { routes } from './app.routes';
import { Api } from './core/api';
import { authInterceptor } from './core/auth';
import { APP_CONFIG } from './core/config';
import { HttpApi } from './core/http-api';
import { MockApi } from './core/mock-api';

export const appConfig: ApplicationConfig = {
  providers: [
    provideZoneChangeDetection({ eventCoalescing: true }),
    provideRouter(routes, withComponentInputBinding()),
    provideHttpClient(withInterceptors([authInterceptor])),
    // The screens ask for "Api"; this line decides which implementation they get.
    { provide: Api, useClass: APP_CONFIG.useMockApi ? MockApi : HttpApi },
  ],
};
