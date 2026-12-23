import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { AdminPolicySet, SuperAdminsResponse } from "../types";
import { useSession } from "../auth/session";
import { ErrorBanner, FeedbackBanner, StatusBadge } from "../components/ui";

function isCancelled(err: unknown): boolean {
  return (err as Error | undefined)?.message === "已取消重认证，操作未执行";
}

const MODE_OPTIONS = [
  {
    value: "open",
    title: "开放注册 (open)",
    desc: "任何人均可注册账号（配合邀请码以外的公开互联网暴露场景不推荐）。",
  },
  {
    value: "invite_only",
    title: "仅邀请注册 (invite_only)",
    desc: "必须提供匹配的邀请码（invite_code）才能注册；邀请码留空（空字符串）将彻底关闭公开注册。",
  },
  {
    value: "domain_allowlist",
    title: "域名白名单 (domain_allowlist)",
    desc: "仅允许注册用户名邮箱域名命中白名单的账号（大小写不敏感）。",
  },
];

export function PoliciesPage() {
  const { client, requestStepUp, handleError } = useSession();
  const [policies, setPolicies] = useState<AdminPolicySet | null>(null);
  const [superAdmins, setSuperAdmins] = useState<SuperAdminsResponse | null>(null);
  const [mode, setMode] = useState("open");
  const [domainsText, setDomainsText] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const [grantId, setGrantId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!client) return;
    try {
      const [p, sa] = await Promise.all([client.policies(), client.superAdmins()]);
      setPolicies(p);
      setSuperAdmins(sa);
      setMode(p.registration_mode);
      setDomainsText(p.registration_allowed_domains.join("\n"));
      setError(null);
    } catch (err) {
      setError(handleError(err));
    }
  }, [client, handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  const runPolicyUpdate = async (key: string, value: unknown, label: string) => {
    if (!client) return;
    try {
      const reauth = await requestStepUp();
      const updated = await client.updatePolicy(key, value, reauth);
      setPolicies(updated);
      setMode(updated.registration_mode);
      setDomainsText(updated.registration_allowed_domains.join("\n"));
      setInviteCode("");
      setFeedback(`${label} 已生效并已记录审计`);
      setError(null);
    } catch (err) {
      if (!isCancelled(err)) setError(handleError(err));
    }
  };

  const saveMode = (e: FormEvent) => {
    e.preventDefault();
    void runPolicyUpdate("registration_mode", mode, "注册模式");
  };

  const saveDomains = (e: FormEvent) => {
    e.preventDefault();
    const domains = domainsText
      .split(/[\s,;]+/)
      .map((d) => d.trim())
      .filter(Boolean);
    void runPolicyUpdate("registration_allowed_domains", domains, "域名白名单");
  };

  const saveInviteCode = (clear: boolean) => {
    const value = clear ? "" : inviteCode;
    void runPolicyUpdate("registration_invite_code", value, clear ? "清除邀请码" : "更新邀请码");
  };

  const grant = (e: FormEvent) => {
    e.preventDefault();
    if (!client || !grantId.trim()) return;
    void (async () => {
      try {
        const reauth = await requestStepUp();
        await client.grantSuperAdmin(grantId.trim(), reauth);
        setGrantId("");
        setFeedback("已授予 Super-Admin 权限");
        await load();
      } catch (err) {
        if (!isCancelled(err)) setError(handleError(err));
      }
    })();
  };

  const revoke = async (accountId: string) => {
    if (!client) return;
    try {
      const reauth = await requestStepUp();
      await client.revokeSuperAdmin(accountId, reauth);
      setFeedback("已撤销 Super-Admin 权限");
      await load();
    } catch (err) {
      if (!isCancelled(err)) setError(handleError(err));
    }
  };

  return (
    <section aria-label="策略管理">
      <div className="page-header">
        <div>
          <h1>实例策略与超级管理员</h1>
          <p className="muted">注册准入策略实时门禁公开注册端点；所有策略变更均需强制重认证并写入审计</p>
        </div>
        <button type="button" className="btn" onClick={() => void load()}>刷新</button>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError(null)} />
      <FeedbackBanner message={feedback} onDismiss={() => setFeedback(null)} />

      <div className="grid-2">
        <div className="card">
          <h2>注册准入策略</h2>
          {policies && (
            <>
              <form onSubmit={saveMode}>
                <div className="radio-cards">
                  {MODE_OPTIONS.map((opt) => (
                    <label key={opt.value} className={`radio-card ${mode === opt.value ? "selected" : ""}`}>
                      <input
                        type="radio"
                        name="registration_mode"
                        value={opt.value}
                        checked={mode === opt.value}
                        onChange={() => setMode(opt.value)}
                      />
                      <span>
                        <strong>{opt.title}</strong>
                        <span className="muted small block">{opt.desc}</span>
                      </span>
                    </label>
                  ))}
                </div>
                <button type="submit" className="btn btn-primary">保存注册模式（需重认证）</button>
              </form>

              {mode === "domain_allowlist" && (
                <form onSubmit={saveDomains} className="sub-panel">
                  <label className="field">
                    <span>允许的邮箱域名（每行一个，或用逗号分隔）</span>
                    <textarea
                      rows={5}
                      value={domainsText}
                      onChange={(e) => setDomainsText(e.target.value)}
                      placeholder={"corp.example.com\npartner.example.org"}
                    />
                  </label>
                  <button type="submit" className="btn btn-primary">保存域名白名单（需重认证）</button>
                </form>
              )}

              {mode === "invite_only" && (
                <div className="sub-panel">
                  <p className="muted small">
                    当前状态：
                    {policies.registration_invite_code
                      ? `已设置邀请码（长度 ${policies.registration_invite_code.length} 字符）`
                      : "未设置邀请码 —— 公开注册当前处于彻底关闭状态"}
                  </p>
                  <label className="field">
                    <span>新邀请码</span>
                    <input
                      type="password"
                      autoComplete="off"
                      value={inviteCode}
                      onChange={(e) => setInviteCode(e.target.value)}
                      placeholder="输入新邀请码（绝不明文写入审计元数据）"
                    />
                  </label>
                  <div className="header-actions">
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={!inviteCode.trim()}
                      onClick={() => saveInviteCode(false)}
                    >
                      更新邀请码
                    </button>
                    <button type="button" className="btn btn-danger" onClick={() => saveInviteCode(true)}>
                      清除邀请码（关闭公开注册）
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        <div className="card">
          <h2>Super-Admin 权限主体</h2>
          <p className="muted small">
            数据库授予（accounts.is_super_admin = 1）与环境变量引导白名单（PERSONA_ADMIN_ACCOUNTS）共同构成轨道 2。
          </p>

          <form onSubmit={grant} className="inline-form">
            <input
              type="text"
              value={grantId}
              onChange={(e) => setGrantId(e.target.value)}
              placeholder="输入账号 ID (UUID) 以授予超管"
              aria-label="待授予账号 ID"
            />
            <button type="submit" className="btn btn-primary" disabled={!grantId.trim()}>
              授予（需重认证）
            </button>
          </form>

          {superAdmins && (
            <>
              <table className="data-table" style={{ marginTop: 12 }}>
                <thead>
                  <tr>
                    <th>用户名 / 账号 ID</th>
                    <th>状态</th>
                    <th className="right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {superAdmins.super_admins.length === 0 ? (
                    <tr><td colSpan={3} className="muted center">暂无数据库内 Super-Admin</td></tr>
                  ) : (
                    superAdmins.super_admins.map((sa) => {
                      const envManaged = superAdmins.env_allowlist.some(
                        (e) => e === sa.account_id || e.toLowerCase() === sa.username.toLowerCase(),
                      );
                      return (
                        <tr key={sa.account_id}>
                          <td>
                            <div className="strong">{sa.username}</div>
                            <code className="small">{sa.account_id}</code>
                          </td>
                          <td><StatusBadge status={sa.status} /></td>
                          <td className="right">
                            {envManaged ? (
                              <span className="muted small" title="由 PERSONA_ADMIN_ACCOUNTS 引导">环境白名单托管</span>
                            ) : (
                              <button type="button" className="btn btn-sm btn-danger" onClick={() => void revoke(sa.account_id)}>
                                撤销
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
              <div className="sub-panel">
                <div className="muted small">环境变量白名单（PERSONA_ADMIN_ACCOUNTS，只读展示）：</div>
                {superAdmins.env_allowlist.length === 0 ? (
                  <p className="muted small">未配置</p>
                ) : (
                  <div className="chip-row">
                    {superAdmins.env_allowlist.map((entry) => (
                      <span key={entry} className="chip">{entry}</span>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
