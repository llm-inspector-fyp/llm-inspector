// Where the data comes from, chosen on the login page and remembered in this browser:
//   demo -> MockApi: data lives in the browser, no backend needed (the default).
//   real -> HttpApi: calls the FastAPI backend at apiBaseUrl (start it on port 8000).
export const MODE_KEY = 'llm_inspector_mode';

function savedMode() {
  try { return localStorage.getItem(MODE_KEY); } catch { return null; }
}

// false for the evaluation: the login page has no Data source switch and the app always uses the real backend.
// Set to true to bring back the switch and the browser-only demo data.
const SHOW_DATA_SOURCE_SWITCH = false;

export const APP_CONFIG = {
  showDataSourceSwitch: SHOW_DATA_SOURCE_SWITCH,
  useMockApi: SHOW_DATA_SOURCE_SWITCH && savedMode() !== 'real',
  // Show the "Fill example" buttons on the forms (handy for demos and testing).
  showExampleButtons: false,
  // FYP-1 scope: these are shown on the scan setup page but marked "Planned (FYP-2)" and cannot be picked.
  // Empty both lists to switch them on.
  plannedTools: ['pyrit', 'giskard', 'promptfoo_redteam'],
  plannedCategories: ['ADAPTIVE'],
  // '/api' is forwarded to the FastAPI backend on port 8000 by proxy.conf.json (npm start)
  apiBaseUrl: '/api/v1',
};
