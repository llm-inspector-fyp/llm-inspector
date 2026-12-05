# LLM Inspector

Final Year Project — an LLM vulnerability scanning platform (Angular frontend, FastAPI backend).

## What is in this folder

| Path | What it is |
|---|---|
| `frontend/` | Angular web app: all seven use case screens (UC-01 to UC-07) plus Brain LLM settings |
| `BACKEND_TODO.md` | What the frontend still needs from the backend, and how to run both together |

## Run the frontend

Needs Node.js 20 or newer.

```bash
cd frontend
npm install
npm start
```

Then open http://localhost:4200.

## Backend

The app talks to the FastAPI backend on port 8000 (see `BACKEND_TODO.md` for how to start it).

For the FYP-1 evaluation, `frontend/src/app/core/config.ts` is set so that:
- the login page has no Data source switch (set `SHOW_DATA_SOURCE_SWITCH = true` to bring back the
  browser-only **Demo data** mode, which needs no backend),
- the "Fill example" buttons are hidden (`showExampleButtons`),
- FYP-2 tools and categories are shown but marked "Planned (FYP-2)" (`plannedTools`, `plannedCategories`).

## Where things are in the frontend

| Path | What it does |
|---|---|
| `src/app/app.routes.ts` | One route per screen |
| `src/app/pages/` | One file per screen |
| `src/app/core/api.ts` | The list of backend calls the screens can make |
| `src/app/core/mock-api.ts` | Fake backend (demo data mode) |
| `src/app/core/http-api.ts` | Real backend calls, translated to the frontend's shapes |
| `src/app/core/auth.ts` | Login session, route guard, token header |
| `src/app/core/models.ts` | Data shapes (match the ER diagram in the SRS) |
| `src/styles.css` | All styling |

## Screens and use cases

| Screen | URL | Use case |
|---|---|---|
| Landing page | `/` | Public home page |
| Register | `/register` | UC-01 Register User |
| Verify email | `/verify-email` | UC-01: 6-digit code sent by email |
| Login | `/login` | UC-01 (FR-02) |
| Targets | `/targets` | Home: list of registered targets |
| Register target | `/targets/new` | UC-02 Register Target LLM |
| Configure target | `/targets/:id/configure` | UC-03 Configure Target LLM |
| Select tests and tools | `/targets/:id/scan-setup` | UC-04 Select Tests and Security Tools |
| Scan status | `/scans/:id` | UC-05 Run Scan |
| Scans and reports | `/scans` | UC-06 View Scan Report (history) |
| Report | `/scans/:id/report` | UC-06 View Scan Report, UC-07 Export Report |
| Settings | `/settings` | Brain LLM configuration (FR-28) |
