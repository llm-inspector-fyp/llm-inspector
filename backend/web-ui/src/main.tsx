import { StrictMode, useEffect, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { api } from "./api/client";
import { Layout } from "./components/Layout";
import { History } from "./pages/History";
import { Login } from "./pages/Login";
import { NewScan } from "./pages/NewScan";
import { NewTarget } from "./pages/NewTarget";
import { ScanDetail } from "./pages/ScanDetail";
import "./styles.css";

/** Shows the page only when signed in; otherwise sends the user to /login. */
function RequireAuth({ children }: { children: ReactNode }) {
  const [ok, setOk] = useState<boolean | null>(null);
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    api.me().then(() => setOk(true)).catch(() => setOk(false));
    const onExpired = () => navigate(`/login?next=${encodeURIComponent(location.pathname)}`);
    window.addEventListener("auth:required", onExpired);
    return () => window.removeEventListener("auth:required", onExpired);
  }, [navigate, location.pathname]);

  if (ok === null) return null;
  return ok ? <>{children}</> : <Navigate to={`/login?next=${encodeURIComponent(location.pathname)}`} replace />;
}

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route element={<RequireAuth><Layout /></RequireAuth>}>
          <Route path="/" element={<NewScan />} />
          <Route path="/scans" element={<History />} />
          <Route path="/scans/:scanId" element={<ScanDetail />} />
          <Route path="/targets/new" element={<NewTarget />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
