# Backend: what the Angular frontend still needs

The frontend now talks to the FastAPI backend in
[Syed-Nalain/LLM_Inspector](https://github.com/Syed-Nalain/LLM_Inspector) (`/api/v1`).
Everything the backend already has is used as it is: login, catalog, targets, connection test,
scans, cancel, scan detail and history. The translation lives in
`frontend/src/app/core/http-api.ts`.

These are the gaps, most important first. Until they exist, the frontend keeps the marked parts
in the browser so the flow still works end to end.

| # | Needed for | What to add | Until then |
|---|---|---|---|
| 1 | Report per category | In `AgentRuntime.run_manual_scan`, store the probe's category with each tool call: log `arguments={**call["args"], "owasp_id": call["owasp_id"]}` in `db.log_tool_call`. One line. | Tests show under "Other" |
| 2 | UC-01 Register User (committed) | `POST /auth/register {name, email, password}` → 201 `{user: {id, name, email, emailVerified: false}}`; email a 6-digit code (10 min). `POST /auth/verify-email {email, code}` → 204. `POST /auth/resend-verification {email}` → 204. `POST /auth/login` accepts `{email, password}` and returns `{user, name, email}`; 403 with `detail` for an unverified email. | Registration shows "This server does not support this yet"; login uses the admin password (email ignored) |
| 3 | FR-03 | Targets and scans belong to the user who created them; other users get 404. | One shared admin account |
| 4 | UC-03 Configure Target (committed) | `GET /targets/{id}/profile` → profile or `null`; `POST /targets/{id}/profile/generate {targetType, selectedFeatures, context}` → draft written by the Context Agent (Brain LLM); `PUT /targets/{id}/profile` → saves the approved profile. Shapes: `TargetProfile` in `frontend/src/app/core/models.ts`. | Profile written from a template and kept in the browser |
| 5 | Security | `GET /targets` returns `rest_config.headers` in full, including API keys. Mask secret header values (e.g. `"••••••••"`) in every response. | — |
| 6 | Brain LLM per user (FR-28) | `GET/PUT /settings/brain-llm {provider, endpoint, model, apiKey}`; validate with one test call. | Server's `.env` Brain LLM is used |
| 7 | UC-04 | `GET /targets/{id}/suggested-tests` → `{categories, tools, reasons}` from the Reasoning Engine. `GET/PUT /targets/{id}/scan-config` to keep a saved selection. | Simple rules; selection kept in the browser |
| 8 | Edit / delete target | `PUT /targets/{id}` and `DELETE /targets/{id}`. | Buttons show "not supported yet" |

Errors: keep FastAPI's format (`{"detail": "message"}`, or the validation list). The frontend shows
`detail` as the message and maps validation errors to form fields by the last part of `loc`.

## Running both together

1. Backend (in the backend repo): `pip install -e .`, then set `LLM_INSPECTOR_WEB_PASSWORD` and the Brain
   LLM variables from `.env.example`, then run `llm-inspector-api` (port 8000).
2. Frontend: `cd frontend`, `npm start`. `proxy.conf.json` forwards `/api` to port 8000, so the session
   cookie and the backend's same-origin check work.
3. Open http://localhost:4200/login, choose **Real backend** under "Data source", and log in with the admin
   password.
4. For probes to actually run, the machine needs Garak (`pip install garak`), promptfoo
   (`npm install -g promptfoo`) and a target, for example Ollama with a small model.
