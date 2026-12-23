import { useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { ApiRequestError } from "../api/client";
import { formatErrorMessage, useSession } from "./session";

export function LoginScreen({ initialNotice }: { initialNotice?: string | null }) {
  const { connect } = useSession();
  const [baseUrl, setBaseUrl] = useState("");
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await connect(baseUrl, token);
      setToken("");
    } catch (err) {
      if (err instanceof ApiRequestError && err.status === 503) {
        setError(
          "实例管理面未启用（503 fail-closed）：请配置 PERSONA_ADMIN_TOKEN、PERSONA_ADMIN_ACCOUNTS 或在库内授予 is_super_admin。",
        );
      } else {
        setError(formatErrorMessage(err));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-card">
        <div className="brand-mark">P</div>
        <h1>Persona 企业管理后台</h1>
        <p className="muted">
          独立管理端（persona-admin），仅访问 <code>/api/v1/admin/*</code>，支持双轨鉴权：
          <strong> PERSONA_ADMIN_TOKEN</strong> 或 <strong>OIDC / Passkey Super-Admin</strong> 令牌。
        </p>
        {(error ?? initialNotice) && (
          <div className="alert alert-error" role="alert">
            {error ?? initialNotice}
          </div>
        )}
        <form onSubmit={onSubmit}>
          <label className="field">
            <span>实例地址（留空表示同源部署，例如 https://vault.example.com）</span>
            <input
              type="text"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="https://vault.example.com"
              autoComplete="url"
            />
          </label>
          <label className="field">
            <span>管理员令牌 / Super-Admin 会话令牌 / OIDC Access Token</span>
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="粘贴令牌（仅存于当前标签页 sessionStorage）"
              autoComplete="off"
              required
            />
          </label>
          <button type="submit" className="btn btn-primary btn-block" disabled={busy || !token.trim()}>
            {busy ? "正在验证…" : "验证并进入"}
          </button>
        </form>
        <p className="muted small">
          提示：使用 Passkey Super-Admin 会话令牌时，可执行全部读操作与新鲜会话（≤5 分钟）内的高危 step-up；
          SRP 会话或 OIDC Access Token 具备只读/常规治理能力，但高危操作会被服务端拒绝（403）。
        </p>
      </div>
    </div>
  );
}

export function RequireAdmin({ children }: { children: ReactNode }) {
  const { client, verifying, notice } = useSession();
  if (verifying) {
    return (
      <div className="login-shell">
        <div className="login-card">
          <p className="muted">正在恢复并验证会话…</p>
        </div>
      </div>
    );
  }
  if (!client) {
    return <LoginScreen initialNotice={notice} />;
  }
  return <>{children}</>;
}
