import { useEffect, useState } from "react";
import { SessionProvider, useSession } from "./auth/session";
import { RequireAdmin } from "./auth/RequireAdmin";
import { OverviewPage } from "./pages/OverviewPage";
import { OrgsPage } from "./pages/OrgsPage";
import { UsersPage } from "./pages/UsersPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { SecurityCenterPage } from "./pages/SecurityCenterPage";
import "./styles.css";

type PageKey = "overview" | "orgs" | "users" | "policies" | "security";

const NAV_ITEMS: Array<{ key: PageKey; label: string; group: string }> = [
  { key: "overview", label: "实例总览", group: "总览" },
  { key: "orgs", label: "组织与配额", group: "治理" },
  { key: "users", label: "用户与设备", group: "治理" },
  { key: "policies", label: "策略与超管", group: "治理" },
  { key: "security", label: "安全与合规中心", group: "安全" },
];

function isPageKey(value: string): value is PageKey {
  return NAV_ITEMS.some((item) => item.key === value);
}

function Shell() {
  const { baseUrl, logout } = useSession();
  const [page, setPage] = useState<PageKey>(() => {
    const hash = window.location.hash.replace(/^#/, "");
    return isPageKey(hash) ? hash : "overview";
  });

  useEffect(() => {
    const onHashChange = () => {
      const hash = window.location.hash.replace(/^#/, "");
      if (isPageKey(hash)) setPage(hash);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigate = (next: string) => {
    if (isPageKey(next)) {
      setPage(next);
      window.history.replaceState(null, "", `#${next}`);
    }
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-mark">P</div>
          <div>
            <div className="strong">Persona Admin</div>
            <div className="muted small">企业管理控制台</div>
          </div>
        </div>
        <nav aria-label="主导航">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.key}
              type="button"
              className={`nav-item ${page === item.key ? "nav-active" : ""}`}
              onClick={() => navigate(item.key)}
            >
              {item.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <div className="muted small ellipsis" title={baseUrl || "同源"}>
            目标实例：<code>{baseUrl || "同源"}</code>
          </div>
          <button type="button" className="btn btn-sm btn-ghost btn-block" onClick={() => logout()}>
            退出登录
          </button>
        </div>
      </aside>
      <main className="main-content">
        {page === "overview" && <OverviewPage onNavigate={navigate} />}
        {page === "orgs" && <OrgsPage />}
        {page === "users" && <UsersPage />}
        {page === "policies" && <PoliciesPage />}
        {page === "security" && <SecurityCenterPage />}
      </main>
    </div>
  );
}

export default function App() {
  return (
    <SessionProvider>
      <RequireAdmin>
        <Shell />
      </RequireAdmin>
    </SessionProvider>
  );
}
