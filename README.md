# LLM Inspector

Final Year Project — an LLM vulnerability scanning platform (Angular frontend, Flask backend).

## What is in this folder

| Path | What it is |
|---|---|
| `frontend/` | Angular web app: all seven use case screens (UC-01 to UC-07) plus Brain LLM settings |
| `API_CONTRACT.md` | The endpoints the frontend expects from the Flask backend |

## Run the frontend

Needs Node.js 20 or newer.

```bash
cd frontend
npm install
npm start
```

Then open http://localhost:4200.

## Demo data mode

The frontend currently runs on a built-in fake backend, so it works without Flask. Accounts, targets and
scans are kept in your browser only, and scan results are sample data, not real attacks.

To connect the real backend, open `frontend/src/app/core/config.ts` and set `useMockApi: false`.

## Where things are in the frontend

| Path | What it does |
|---|---|
| `src/app/app.routes.ts` | One route per screen |
| `src/app/pages/` | One file per screen |
| `src/app/core/api.ts` | The list of backend calls the screens can make |
| `src/app/core/mock-api.ts` | Fake backend (demo data mode) |
| `src/app/core/http-api.ts` | Real backend calls |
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
