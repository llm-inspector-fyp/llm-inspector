# LLM Inspector

Final Year Project — an LLM vulnerability scanning platform (Angular frontend, FastAPI backend).

Team: Nalain-e-Muhammad (23F-0031), Ayesha Najeeb (23F-0052), Amama Mukhtar (23F-0049).
Supervisor: Dr. Adeel Ashraf Cheema. Co-supervisor: Dr. Muhammad Usama. FAST-NUCES CFD.

## What is in this repository

| Path | What it is |
|---|---|
| `frontend/` | Angular web app: all seven use case screens (UC-01 to UC-07) plus Brain LLM settings |
| `backend/` | FastAPI backend: accounts, targets, scans, and the scan tools (Garak, promptfoo, PyRIT, Giskard) |
| `BACKEND_TODO.md` | What the frontend still needs from the backend |

## How to run the whole app (Windows, step by step)

The app has three parts. All three must be running:

| Part | What it does | Where it runs |
|---|---|---|
| Ollama | The test chatbot that gets scanned (`qwen2.5:0.5b`) and the Brain LLM | Port 11434 |
| Backend (FastAPI) | Accounts, targets, scans, Garak and promptfoo | Port 8000 |
| Frontend (Angular) | The website | Port 4200 |

### A. First time on a new laptop (once, about 1 to 2 hours)

1. Install these (use the default options):
   - Python 3.12: https://www.python.org/downloads/ (tick **Add python.exe to PATH**)
   - Node.js 20 or newer (LTS): https://nodejs.org
   - Git: https://git-scm.com/download/win
   - Ollama: https://ollama.com/download
2. Open **PowerShell** and download the test model (about 400 MB):
   ```powershell
   ollama pull qwen2.5:0.5b
   ```
3. Get the code (backend and frontend are both in this one repository), then install the backend:
   ```powershell
   cd $HOME
   git clone https://github.com/llm-inspector-fyp/llm-inspector.git
   cd llm-inspector\backend
   py -3.12 -m venv .venv
   .venv\Scripts\python -m pip install -e ".[dev]"
   .venv\Scripts\python -m pip install garak
   npm install -g promptfoo
   ```
   `".[dev]"` is what brings in pytest, so `.venv\Scripts\python -m pytest -q` works.
   Plain `pip install -e .` installs the app only and `pytest` is then "No module named pytest".
4. Make the settings file: copy `.env.example` to `.env` in the same `backend` folder
   (`copy .env.example .env`), open it in Notepad and set these lines.
   **Ask Amama for the email key privately. Never put `.env` on GitHub or in a group chat.**
   ```
   LLM_INSPECTOR_WEB_PASSWORD=choose-an-admin-password
   LLM_INSPECTOR_SMTP_HOST=smtp-relay.brevo.com
   LLM_INSPECTOR_SMTP_PORT=2525
   LLM_INSPECTOR_SMTP_USER=(from Amama)
   LLM_INSPECTOR_SMTP_PASSWORD=(from Amama)
   LLM_INSPECTOR_SMTP_FROM=(from Amama)
   LLM_INSPECTOR_PROVIDER=ollama
   OLLAMA_BASE_URL=http://localhost:11434
   LLM_INSPECTOR_BASE_URL=http://localhost:11434
   LLM_INSPECTOR_MODEL=qwen2.5:0.5b
   ```
5. Install the frontend:
   ```powershell
   cd $HOME\llm-inspector\frontend
   npm install
   ```

### B. Every time you want to use it

1. **Ollama:** open Ollama from the Start menu. A llama icon appears in the taskbar tray.
   Check that the model is there:
   ```powershell
   ollama list
   ```
2. **Backend:** open a PowerShell window and run (leave the window open):
   ```powershell
   cd $HOME\llm-inspector\backend
   .venv\Scripts\llm-inspector-api.exe
   ```
   Ready when it says `Uvicorn running on http://127.0.0.1:8000`.
3. **Frontend:** open a **second** PowerShell window and run (leave it open too):
   ```powershell
   cd $HOME\llm-inspector\frontend
   npm start
   ```
   Ready when it says `Local: http://localhost:4200/`.
4. Open **http://localhost:4200** in the browser.
   - Log in as admin: email `admin`, password = `LLM_INSPECTOR_WEB_PASSWORD` from `.env`, or
   - Register a new account: the 6-digit code arrives by email (check Spam the first time).
5. To stop: press **Ctrl + C** in both PowerShell windows.

### C. Demo flow (FYP-1 use cases)

1. UC-01: Register, enter the emailed code, log in.
2. UC-02: Targets, Register target. Endpoint `http://localhost:11434/api/chat`, provider Ollama,
   model `qwen2.5:0.5b`, no API key. Test connection, then save.
3. UC-03: Configure target. Fill in the purpose, generate the profile (the Brain LLM writes it), approve.
4. UC-04: Select tests and tools. Pick Prompt Injection and System Prompt Leakage, tools Garak and
   promptfoo, intensity Very Small. Save the selection.
5. UC-05: Run scan. A Very Small scan takes about 3 to 5 minutes. Then open the report.

### D. If something goes wrong

| Problem | Fix |
|---|---|
| Website shows errors or "cannot reach the server" | The backend window is closed. Start it again (step B2). |
| Test connection fails, or every test in a scan is "failed" | Ollama is not running, or the model is missing. Open Ollama and run `ollama list`. |
| "We could not send the verification email" | Check the SMTP lines in `.env`. Some networks block port 587; use 2525. |
| "Port 4200 is already in use" | Another `npm start` is still running. Close that window, or press `y` to use another port. |
| `pytest` says "No module named pytest" | The venv was made with `pip install -e .`. Run `.venv\Scripts\python -m pip install -e ".[dev]"`. |
| Two promptfoo tests fail with `WinError 193` | Known on Windows: pytest cannot launch the promptfoo npm shim. The other tests must still pass. |
| Login says "Verify your email" | Click **Open LLM Inspector** in the email. The link carries your address and code, so it works in any browser. |

## Backend

The app talks to the FastAPI backend in `backend/` on port 8000 (section B above shows how to start it).

For the FYP-1 evaluation, `frontend/src/app/core/config.ts` is set so that:
- the login page has no Data source switch (set `SHOW_DATA_SOURCE_SWITCH = true` to bring back the
  browser-only **Demo data** mode, which needs no backend),
- the "Fill example" buttons are hidden (`showExampleButtons`),
- all five tools can be picked; the Adaptive category is still marked "Planned (FYP-2)" (`plannedTools`, `plannedCategories`).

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
