import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { AdminUser, LoginWatchData, UserDevice } from "../types";
import { formatTimestamp } from "../utils/format";
import { useSession } from "../auth/session";
import {
  ErrorBanner,
  FeedbackBanner,
  StatusBadge,
  TierBadge,
} from "../components/ui";

function isCancelled(err: unknown): boolean {
  return (err as Error | undefined)?.message === "已取消重认证，操作未执行";
}

function DevicesPanel({ accountId, onClose }: { accountId: string; onClose: () => void }) {
  const { client, requestStepUp, handleError } = useSession();
  const [devices, setDevices] = useState<UserDevice[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!client) return;
    try {
      const res = await client.userDevices(accountId);
      setDevices(res.devices);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    }
  }, [client, accountId, handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  const revoke = async (deviceId: string) => {
    if (!client) return;
    try {
      const reauth = await requestStepUp();
      await client.revokeUserDevice(accountId, deviceId, reauth);
      setFeedback(`设备 ${deviceId} 的账号授权已撤销`);
      await load();
    } catch (err) {
      if (!isCancelled(err)) setError(handleError(err));
    }
  };

  return (
    <div className="drawer card" role="region" aria-label="账号设备列表">
      <div className="page-header">
        <h3>设备授权治理 — <code>{accountId.slice(0, 12)}</code></h3>
        <button type="button" className="btn btn-sm" onClick={onClose}>收起</button>
      </div>
      <ErrorBanner message={error} />
      <FeedbackBanner message={feedback} onDismiss={() => setFeedback(null)} />
      <table className="data-table">
        <thead>
          <tr>
            <th>设备名 / ID</th>
            <th>状态</th>
            <th>授权时间</th>
            <th>撤销时间</th>
            <th className="right">操作</th>
          </tr>
        </thead>
        <tbody>
          {devices.length === 0 ? (
            <tr><td colSpan={5} className="muted center">暂无设备记录</td></tr>
          ) : (
            devices.map((d) => (
              <tr key={d.id}>
                <td>
                  <div className="strong">{d.device_name}</div>
                  <code className="small">{d.device_id}</code>
                </td>
                <td><StatusBadge status={d.status} /></td>
                <td>{formatTimestamp(d.authorized_at ?? d.created_at)}</td>
                <td>{formatTimestamp(d.revoked_at)}</td>
                <td className="right">
                  {d.status !== "revoked" && (
                    <button type="button" className="btn btn-sm btn-danger" onClick={() => void revoke(d.device_id)}>
                      撤销设备
                    </button>
                  )}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

function LoginLedgerPanel() {
  const { client, handleError } = useSession();
  const [data, setData] = useState<LoginWatchData | null>(null);
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!client) return;
    try {
      const res = await client.loginWatch({ anomaliesOnly, limit: 300 });
      setData(res);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    }
  }, [client, anomaliesOnly, handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div>
      <ErrorBanner message={error} />
      <div className="filter-bar card">
        <label className="inline-check">
          <input
            type="checkbox"
            checked={anomaliesOnly}
            onChange={(e) => setAnomaliesOnly(e.target.checked)}
          />
          仅显示异常（NOTICE / ALERT，过滤常规 INFO）
        </label>
        <button type="button" className="btn btn-sm" onClick={() => void load()}>刷新台账</button>
        <span className="muted small">提示：登录台账位于服务端进程内存，实例重启后重新累计。</span>
      </div>
      {data && (
        <>
          <div className="card table-card">
            <h3>近期登录事件（{data.events.length}）</h3>
            <table className="data-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>级别</th>
                  <th>设备标识</th>
                  <th>来源 IP / 地区</th>
                  <th>结果</th>
                </tr>
              </thead>
              <tbody>
                {data.events.length === 0 ? (
                  <tr><td colSpan={5} className="muted center">暂无匹配的登录事件</td></tr>
                ) : (
                  data.events.map((ev, idx) => (
                    <tr key={`${ev.at_ms}-${idx}`}>
                      <td>{formatTimestamp(ev.at_ms)}</td>
                      <td><TierBadge tier={ev.tier} /></td>
                      <td>
                        <code>{ev.device}</code>
                        {ev.new_device && <span className="badge badge-warn" style={{ marginLeft: 6 }}>新设备</span>}
                      </td>
                      <td>{ev.ip} · {ev.geo}</td>
                      <td>
                        <StatusBadge status={ev.success ? "ok" : "error"} label={ev.success ? "成功" : "失败"} />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="card table-card" style={{ marginTop: 16 }}>
            <h3>已跟踪设备摘要（{data.devices.length}）</h3>
            <table className="data-table">
              <thead>
                <tr>
                  <th>设备</th>
                  <th>最近来源</th>
                  <th>成功 / 失败次数</th>
                  <th>最近活跃</th>
                </tr>
              </thead>
              <tbody>
                {data.devices.slice(0, 100).map((d) => (
                  <tr key={d.device}>
                    <td><code>{d.device}</code></td>
                    <td>{d.last_ip} · {d.last_geo}</td>
                    <td>
                      <span className="text-ok">{d.ok_count}</span> /{" "}
                      <span className={d.fail_count > 0 ? "text-danger" : ""}>{d.fail_count}</span>
                    </td>
                    <td>{formatTimestamp(d.last_seen_ms)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

export function UsersPage() {
  const { client, requestStepUp, handleError } = useSession();
  const [tab, setTab] = useState<"accounts" | "ledger">("accounts");
  const [username, setUsername] = useState("");
  const [status, setStatus] = useState("");
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [devicesFor, setDevicesFor] = useState<string | null>(null);

  const load = useCallback(
    async (override?: { username?: string; status?: string }) => {
      if (!client) return;
      try {
        const res = await client.users({
          username: (override?.username ?? username).trim() || undefined,
          status: override?.status ?? (status || undefined),
        });
        setUsers(res.users);
        setError(null);
      } catch (err) {
        setError(handleError(err));
      }
    },
    [client, username, status, handleError],
  );

  useEffect(() => {
    void load();
  }, []);

  const submitSearch = (e: FormEvent) => {
    e.preventDefault();
    void load();
  };

  const setAccountStatus = async (u: AdminUser, action: "lock" | "unlock") => {
    if (!client) return;
    try {
      const reauth = await requestStepUp();
      await client.setUserStatus(u.id, action, reauth);
      setFeedback(action === "lock" ? `已冻结账号 ${u.username}（既有会话已立即失效）` : `已解锁账号 ${u.username}`);
      await load();
    } catch (err) {
      if (!isCancelled(err)) setError(handleError(err));
    }
  };

  const revokeSessions = async (u: AdminUser) => {
    if (!client) return;
    try {
      const reauth = await requestStepUp();
      const res = await client.revokeUserSessions(u.id, reauth);
      setFeedback(`已强制撤销 ${u.username} 的 ${res.revoked} 个活跃会话`);
    } catch (err) {
      if (!isCancelled(err)) setError(handleError(err));
    }
  };

  return (
    <section aria-label="用户治理">
      <div className="page-header">
        <div>
          <h1>用户与目录治理</h1>
          <p className="muted">账号检索、冻结/解锁、强制会话撤销、设备授权与登录行为台账</p>
        </div>
      </div>

      <div className="tab-bar">
        <button
          type="button"
          className={`tab ${tab === "accounts" ? "tab-active" : ""}`}
          onClick={() => setTab("accounts")}
        >
          账号管理
        </button>
        <button
          type="button"
          className={`tab ${tab === "ledger" ? "tab-active" : ""}`}
          onClick={() => setTab("ledger")}
        >
          设备与登录台账
        </button>
      </div>

      {tab === "ledger" ? (
        <LoginLedgerPanel />
      ) : (
        <>
          <ErrorBanner message={error} onDismiss={() => setError(null)} />
          <FeedbackBanner message={feedback} onDismiss={() => setFeedback(null)} />
          <form className="filter-bar card" onSubmit={submitSearch}>
            <label className="grow">
              用户名检索（模糊匹配）
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="alice / example.com…"
              />
            </label>
            <label>
              账号状态
              <select value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">全部状态</option>
                <option value="active">正常 (active)</option>
                <option value="locked">已锁定 (locked)</option>
                <option value="pending_recovery">待恢复 (pending_recovery)</option>
              </select>
            </label>
            <div className="filter-actions">
              <button type="submit" className="btn btn-primary">检索</button>
            </div>
          </form>

          <div className="card table-card">
            <table className="data-table">
              <thead>
                <tr>
                  <th>账号</th>
                  <th>状态</th>
                  <th>最近登录</th>
                  <th>创建时间</th>
                  <th className="right">治理操作</th>
                </tr>
              </thead>
              <tbody>
                {users.length === 0 ? (
                  <tr><td colSpan={5} className="muted center">未找到匹配账号</td></tr>
                ) : (
                  users.map((u) => (
                    <tr key={u.id}>
                      <td>
                        <div className="strong">
                          {u.username}
                          {u.is_super_admin && <span className="badge badge-warn" style={{ marginLeft: 6 }}>超管</span>}
                        </div>
                        <div className="muted small">
                          {u.display_name || "-"} · <code>{u.id.slice(0, 8)}</code>
                        </div>
                      </td>
                      <td><StatusBadge status={u.status} /></td>
                      <td>{formatTimestamp(u.last_login_at)}</td>
                      <td>{formatTimestamp(u.created_at)}</td>
                      <td className="right actions-cell">
                        {u.status === "locked" ? (
                          <button type="button" className="btn btn-sm btn-primary" onClick={() => void setAccountStatus(u, "unlock")}>解锁</button>
                        ) : (
                          <button type="button" className="btn btn-sm btn-warn" onClick={() => void setAccountStatus(u, "lock")}>冻结</button>
                        )}{" "}
                        <button type="button" className="btn btn-sm" onClick={() => void revokeSessions(u)}>撤销会话</button>{" "}
                        <button type="button" className="btn btn-sm" onClick={() => setDevicesFor(devicesFor === u.id ? null : u.id)}>
                          {devicesFor === u.id ? "收起设备" : "设备"}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          {devicesFor && <DevicesPanel accountId={devicesFor} onClose={() => setDevicesFor(null)} />}
        </>
      )}
    </section>
  );
}
