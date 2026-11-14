# LLM Inspector — API contract (frontend ↔ Flask backend)

This is the list of endpoints the Angular frontend calls. The frontend code for each call is in
`frontend/src/app/core/http-api.ts`, and the JSON shapes are in `frontend/src/app/core/models.ts`.

Until the backend has these endpoints, the frontend runs on a built-in fake backend
(`mock-api.ts`). To switch to the real backend, set `useMockApi: false` in
`frontend/src/app/core/config.ts`.

## Rules for every endpoint

- Base URL: `http://localhost:5000/api`
- Request and response bodies are JSON, with camelCase field names.
- Every endpoint except register and login needs the header `Authorization: Bearer <token>`.
- A user only ever sees their own targets, scans and reports (FR-03). Anything else returns 404.
- Errors return a 4xx/5xx status with this body. `fields` is optional and maps a form field to its message:

```json
{ "message": "Please correct the highlighted fields.", "fields": { "email": "This email is already registered." } }
```

- The backend must allow CORS from `http://localhost:4200` (the Angular dev server).
- API keys are write-only: responses return `"••••••••"` (or `""` when none is stored), never the real key.
  When the frontend sends back an empty or masked key on update, keep the stored key.

## UC-01 Register User (FR-01 to FR-03)

| Method | Path | Body | Returns |
|---|---|---|---|
| POST | `/auth/register` | `{ name, email, password }` | `{ user: User }` |
| POST | `/auth/verify-email` | `{ email, code }` | 204 |
| POST | `/auth/resend-verification` | `{ email }` | `{}` |
| POST | `/auth/login` | `{ email, password }` | `{ token, user: User }` |

Field errors used by the form: `name`, `email`, `password`. Duplicate email → 409 with `fields.email`.
Passwords are stored with a salted hash (NFR-02).

Email verification: `register` creates the account with `emailVerified: false` and emails a 6-digit code
(valid for 10 minutes). `verify-email` returns 400 with a `message` for a wrong or expired code.
`login` for an unverified account returns 403 with `fields.emailUnverified: "true"`; the frontend then
opens the verification screen. The backend never returns the code itself (`demoCode` exists only in the mock).

## UC-02 Register Target LLM (FR-04 to FR-09)

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/targets` | — | `Target[]` |
| GET | `/targets/{id}` | — | `Target` |
| POST | `/targets/test-connection` | `TargetInput` | `ConnectionResult` |
| POST | `/targets` | `TargetInput` | `Target` |
| PUT | `/targets/{id}` | `TargetInput` | `Target` |
| DELETE | `/targets/{id}` | — | 204 |

- `POST /targets` must reject when `authorizationConfirmed` is false, and when the connection test fails.
- `test-connection` returns 200 with `ok: false` when the endpoint is unreachable; it returns 400 only for invalid fields.
- `Target.hasApprovedProfile` and `Target.hasScanConfig` are computed by the backend; the UI uses them to show the next step.
- Field errors: `name`, `apiEndpoint`, `model`, `apiKey`, `authHeaderName`, `authorizationConfirmed`.

## UC-03 Configure Target LLM (FR-10 to FR-12)

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/targets/{id}/profile` | — | `TargetProfile` or `null` |
| POST | `/targets/{id}/profile/generate` | `ProfileInput` | `TargetProfile` with `approved: false` (not saved) |
| PUT | `/targets/{id}/profile` | `TargetProfile` | `TargetProfile` with `approved: true` (saved) |

`generate` is where the Context Agent writes the `profile` summary. The user edits it, then `PUT` saves it.
Field errors: `targetType`, `purpose`, `profile`.

## UC-04 Select Tests and Security Tools (FR-13 to FR-18)

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/catalog` | — | `{ categories: TestCategory[], tools: SecurityTool[] }` |
| GET | `/targets/{id}/suggested-tests` | — | `{ categories: string[], tools: string[], reasons: string[] }` |
| GET | `/targets/{id}/scan-config` | — | `ScanConfig` or `null` |
| PUT | `/targets/{id}/scan-config` | `ScanConfig` | `ScanConfig` with `savedAt` |

- A tool that is not installed is returned with `available: false`; never silently replaced (FR-18).
- `suggested-tests` is the Reasoning Engine's proposal from the approved profile.
- Field errors: `categories`, `tools`, `maxRequests`, `timeoutSeconds`, `adaptiveTestLimit`.

## UC-05 Run Scan (FR-19 to FR-22)

| Method | Path | Body | Returns |
|---|---|---|---|
| POST | `/scans` | `{ targetId }` | `ScanRun` with `status: "running"` |
| GET | `/scans/{id}` | — | `ScanRun` |
| POST | `/scans/{id}/cancel` | — | `ScanRun` |

- `POST /scans` must return 400 with a clear `message` when the target is not ready: authorization missing,
  connection not validated, no approved profile, no scan configuration, or Brain LLM not validated (FR-09).
- The scan runs in the background. The frontend calls `GET /scans/{id}` once per second until `status`
  is no longer `running`. (The existing prototype streams events with SSE; polling this endpoint is enough for the UI.)
- `ScanRun.tests[]` lists every planned test with `status`: `pending`, `running`, `completed`, `failed`, `unexecuted`,
  and for completed tests an `outcome`: `successful_attack`, `unsuccessful_attack`, `inconclusive`.
- A failed request is `status: "failed"` with no outcome; it is never counted as an unsuccessful attack (FR-22, FR-32).
- Cancel stops scheduling new tests; remaining tests become `unexecuted` and finished results are kept (FR-21).

## UC-06 View Scan Report and UC-07 Export Report (FR-34 to FR-43)

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/scans` | — | `ScanRun[]`, newest first |
| GET | `/scans/{id}/report` | — | `Report` |
| GET | `/scans/{id}/report/export` | — | JSON file download (`Content-Disposition: attachment`) |

- `Report.partial` is true when the scan was cancelled or failed before all tests finished (FR-37).
- `summary.attackSuccessRate` = successful ÷ (successful + unsuccessful + inconclusive). Execution failures are excluded (FR-36).
- The export must not contain API keys or other secrets (FR-43).

## Brain LLM settings (FR-28)

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/settings/brain-llm` | — | `BrainConfig` or `null` |
| PUT | `/settings/brain-llm` | `BrainConfig` | `BrainConfig` with `validated: true` |

`PUT` validates the configuration by making one test call to the Brain LLM. Field errors: `provider`, `model`, `endpoint`, `apiKey`.
