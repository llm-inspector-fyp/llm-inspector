// One switch for the whole app.
// true  -> MockApi: data lives in the browser, no backend needed.
// false -> HttpApi: calls the Flask backend at apiBaseUrl.
export const APP_CONFIG = {
  useMockApi: true,
  // Show the "Fill example" buttons on the forms (handy for demos and testing).
  showExampleButtons: true,
  apiBaseUrl: 'http://localhost:5000/api',
};
