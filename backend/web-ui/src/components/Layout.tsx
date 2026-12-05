import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { api } from "../api/client";

export function Layout() {
  const navigate = useNavigate();
  const signOut = async () => {
    await api.logout().catch(() => undefined);
    navigate("/login");
  };
  return (
    <div className="shell">
      <header className="topbar">
        <span className="brand">LLM Inspector</span>
        <nav>
          <NavLink to="/" end>New scan</NavLink>
          <NavLink to="/scans">History</NavLink>
          <NavLink to="/targets/new">Add target</NavLink>
        </nav>
        <button className="link" onClick={signOut}>Sign out</button>
      </header>
      <main className="page">
        <Outlet />
      </main>
    </div>
  );
}
