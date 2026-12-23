import { Fragment, useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import type {
  AdminOrg,
  AuditEvent,
  ComplianceMatrix,
  Diagnostics,
  ExportFormat,
  LoginWatchData,
  OrgEvent,
} from "../types";
import { downloadTextFile, formatTimestamp } from "../utils/format";
import { useSession } from "../auth/session";
import {
  ErrorBanner,
  FeedbackBanner,
  StatusBadge,
  StatCard,
  TierBadge,
  policyLabel,
} from "../components/ui";

function prettyMaybeJson(raw: string | null | undefined): string {
  if (!raw) return "-";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function AuditBrowser() {
  const { client, handleError } = useSession();
  const [source, setSource] = useState<"audit" | "org">("audit");
  const [orgs, setOrgs] = useState<AdminOrg[]>([]);
  const [action, setAction] = useState("");
  const [userId, setUserId] = useState("");
  const [resourceType, setResourceType] = useState("");
  const [orgId, setOrgId] = useState("");
  const [eventType, setEventType] = useState("");
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [orgEvents, setOrgEvents] = useState<OrgEvent[]>([]);
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined]);
  const [pageIdx, setPageIdx] = useState(0);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  useEffect(() => {
    if (!client) return;
    void client
      .orgs()
      .then((r) => setOrgs(r.orgs))
      .catch(() => {
        // Org dropdown is an aid; failure must not block audit browsing.
      });
  }, [client]);

  const fetchPage = useCallback(
    async (page: number, cursor: string | undefined) => {
      if (!client) return;
      try {
        if (source === "audit") {
          const res = await client.audit({
            action: action.trim() || undefined,
            user_id: userId.trim() || undefined,
            resource_type: resourceType.trim() || undefined,
            cursor,
          });
          setAuditEvents(res.events);
          setNextCursor(res.next_cursor);
        } else {
          const res = await client.orgEvents({
            org_id: orgId || undefined,
            event_type: eventType.trim() || undefined,
            cursor,
          });
          setOrgEvents(res.events);
          setNextCursor(res.next_cursor);
        }
        setPageIdx(page);
        setCursorStack((prev) => {
          const copy = prev.slice(0, page + 1);
          copy[page] = cursor;
          return copy;
        });
        setError(null);
      } catch (err) {
        setError(handleError(err));
      }
    },
    [client, source, action, userId, resourceType, orgId, eventType, handleError],
  );

  useEffect(() => {
    setCursorStack([undefined]);
    void fetchPage(0, undefined);
  }, [source]);

  const search = (e: FormEvent) => {
    e.preventDefault();
    setCursorStack([undefined]);
    void fetchPage(0, undefined);
  };

  const exportAs = async (format: ExportFormat) => {
    if (!client) return;
    try {
      const file =
        source === "audit"
          ? await client.auditExport({
              action: action.trim() || undefined,
              user_id: userId.trim() || undefined,
              resource_type: resourceType.trim() || undefined,
              format,
            })
          : await client.orgEventsExport({
              org_id: orgId || undefined,
              event_type: eventType.trim() || undefined,
              format,
            });
      downloadTextFile(file);
      setFeedback(`已导出 ${file.filename}（${format.toUpperCase()}）`);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    }
  };

  return (
    <div>
      <ErrorBanner message={error} onDismiss={() => setError(null)} />
      <FeedbackBanner message={feedback} onDismiss={() => setFeedback(null)} />

      <div className="filter-bar card">
        <div className="tab-bar compact">
          <button
            type="button"
            className={`tab ${source === "audit" ? "tab-active" : ""}`}
            onClick={() => setSource("audit")}
          >
            全实例审计 (audit_events)
          </button>
          <button
            type="button"
            className={`tab ${source === "org" ? "tab-active" : ""}`}
            onClick={() => setSource("org")}
          >
            组织事件 (org_events)
          </button>
        </div>
      </div>

      <form className="filter-bar card" onSubmit={search}>
        {source === "audit" ? (
          <>
            <label>
              Action
              <input type="text" value={action} onChange={(e) => setAction(e.target.value)} placeholder="admin.orgs.suspend" />
            </label>
            <label>
              Actor / user_id
              <input type="text" value={userId} onChange={(e) => setUserId(e.target.value)} placeholder="admin 或账号 ID" />
            </label>
            <label>
              resource_type
              <input type="text" value={resourceType} onChange={(e) => setResourceType(e.target.value)} placeholder="admin / sync…" />
            </label>
          </>
        ) : (
          <>
            <label>
              目标组织（分组织过滤）
              <select value={orgId} onChange={(e) => setOrgId(e.target.value)}>
                <option value="">全部组织</option>
                {orgs.map((o) => (
                  <option key={o.id} value={o.id}>{o.name}</option>
                ))}
              </select>
            </label>
            <label>
              event_type
              <input type="text" value={eventType} onChange={(e) => setEventType(e.target.value)} placeholder="member_invited / key_rotated…" />
            </label>
          </>
        )}
        <div className="filter-actions">
          <button type="submit" className="btn btn-primary">查询</button>
        </div>
        <div className="export-bar">
          <span className="muted small">导出当前过滤条件：</span>
          <button type="button" className="btn btn-sm" onClick={() => void exportAs("csv")}>CSV</button>
          <button type="button" className="btn btn-sm" onClick={() => void exportAs("json")}>JSON</button>
          <button type="button" className="btn btn-sm" onClick={() => void exportAs("siem")}>SIEM (NDJSON)</button>
        </div>
      </form>

      <div className="card table-card">
        {source === "audit" ? (
          <table className="data-table">
            <thead>
              <tr>
                <th>接收时间</th>
                <th>Action</th>
                <th>Actor</th>
                <th>资源</th>
                <th>结果</th>
              </tr>
            </thead>
            <tbody>
              {auditEvents.length === 0 ? (
                <tr><td colSpan={5} className="muted center">无审计事件</td></tr>
              ) : (
                auditEvents.map((ev) => (
                  <Fragment key={ev.id}>
                    <tr className="clickable-row" onClick={() => setExpandedId(expandedId === ev.id ? null : ev.id)}>
                      <td className="nowrap">{formatTimestamp(ev.received_at)}</td>
                      <td><code>{ev.action}</code></td>
                      <td><code className="small">{ev.user_id ?? "-"}</code></td>
                      <td className="small">
                        {ev.resource_type}
                        {ev.resource_id && <div className="muted">{ev.resource_id.slice(0, 12)}</div>}
                      </td>
                      <td><StatusBadge status={ev.success ? "ok" : "error"} label={ev.success ? "成功" : "失败"} /></td>
                    </tr>
                    {expandedId === ev.id && (
                      <tr className="detail-row">
                        <td colSpan={5}>
                          <pre className="code-block">{prettyMaybeJson(ev.metadata)}</pre>
                          {ev.error_message && <p className="text-danger small">{ev.error_message}</p>}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))
              )}
            </tbody>
          </table>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>发生时间</th>
                <th>组织</th>
                <th>事件类型</th>
                <th>操作者</th>
                <th>目标</th>
              </tr>
            </thead>
            <tbody>
              {orgEvents.length === 0 ? (
                <tr><td colSpan={5} className="muted center">无组织事件</td></tr>
              ) : (
                orgEvents.map((ev) => (
                  <Fragment key={ev.id}>
                    <tr className="clickable-row" onClick={() => setExpandedId(expandedId === ev.id ? null : ev.id)}>
                      <td className="nowrap">{formatTimestamp(ev.created_at)}</td>
                      <td><code className="small">{orgs.find((o) => o.id === ev.org_id)?.name ?? ev.org_id.slice(0, 8)}</code></td>
                      <td><code>{ev.event_type}</code></td>
                      <td><code className="small">{ev.actor_account_id ?? "system"}</code></td>
                      <td className="small">{ev.target_type ?? "-"}</td>
                    </tr>
                    {expandedId === ev.id && (
                      <tr className="detail-row">
                        <td colSpan={5}>
                          <pre className="code-block">{prettyMaybeJson(ev.payload)}</pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))
              )}
            </tbody>
          </table>
        )}
        <div className="pagination-bar">
          <button
            type="button"
            className="btn btn-sm"
            disabled={pageIdx === 0}
            onClick={() => void fetchPage(pageIdx - 1, cursorStack[pageIdx - 1])}
          >
            ← 上一页
          </button>
          <span className="muted small">第 {pageIdx + 1} 页</span>
          <button
            type="button"
            className="btn btn-sm"
            disabled={!nextCursor}
            onClick={() => void fetchPage(pageIdx + 1, nextCursor ?? undefined)}
          >
            下一页 →
          </button>
        </div>
      </div>
    </div>
  );
}

function AnomalyAlertsPanel() {
  const { client, handleError } = useSession();
  const [data, setData] = useState<LoginWatchData | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!client) return;
    try {
      const res = await client.loginWatch({ anomaliesOnly: true, limit: 500 });
      setData(res);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    }
  }, [client, handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  const alerts = data?.events.filter((e) => e.tier === "alert") ?? [];
  const notices = data?.events.filter((e) => e.tier === "notice") ?? [];

  return (
    <div>
      <ErrorBanner message={error} onDismiss={() => setError(null)} />
      <div className="header-actions" style={{ marginBottom: 12 }}>
        <button type="button" className="btn" onClick={() => void load()}>刷新告警</button>
        <span className="muted small">来自 login_watch 实时台账（排除常规 INFO 事件）</span>
      </div>
      <div className="stat-grid">
        <StatCard title="ALERT 严重异常" value={alerts.length} tone={alerts.length > 0 ? "danger" : "ok"} hint="新地点/突发失败等高危信号" />
        <StatCard title="NOTICE 关注信号" value={notices.length} tone={notices.length > 0 ? "warn" : "ok"} hint="新设备首次登录等" />
        <StatCard title="台账跟踪设备数" value={data?.devices.length ?? 0} hint="含常规与异常登录设备" />
      </div>
      <div className="card table-card">
        <table className="data-table">
          <thead>
            <tr>
              <th>时间</th>
              <th>级别</th>
              <th>设备</th>
              <th>IP / 地理位置</th>
              <th>认证结果</th>
            </tr>
          </thead>
          <tbody>
            {!data || data.events.length === 0 ? (
              <tr><td colSpan={5} className="muted center">当前无 NOTICE / ALERT 异常告警</td></tr>
            ) : (
              data.events.map((ev, idx) => (
                <tr key={`${ev.at_ms}-${idx}`}>
                  <td>{formatTimestamp(ev.at_ms)}</td>
                  <td><TierBadge tier={ev.tier} /></td>
                  <td><code>{ev.device}</code></td>
                  <td>{ev.ip} · {ev.geo}</td>
                  <td><StatusBadge status={ev.success ? "ok" : "error"} label={ev.success ? "成功" : "失败"} /></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function CompliancePanel() {
  const { client, handleError } = useSession();
  const [matrix, setMatrix] = useState<ComplianceMatrix | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!client) return;
    try {
      const res = await client.complianceMatrix();
      setMatrix(res);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    }
  }, [client, handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!matrix && !error) return <p className="muted">正在加载合规矩阵…</p>;
  const policyKeys = matrix?.baseline_rules.map((r) => r.policy_key) ?? [];

  return (
    <div>
      <ErrorBanner message={error} />
      {matrix && (
        <>
          <div className="stat-grid">
            <StatCard title="达标组织" value={matrix.summary.orgs_compliant} tone="ok" hint={`共 ${matrix.summary.orgs_total} 个组织`} />
            <StatCard title="未达标组织" value={matrix.summary.orgs_non_compliant} tone={matrix.summary.orgs_non_compliant > 0 ? "warn" : "default"} />
            {Object.entries(matrix.summary.policy_coverage).map(([key, count]) => (
              <StatCard key={key} title={policyLabel(key)} value={`${count} / ${matrix.summary.orgs_total}`} hint="已启用该策略的组织数" />
            ))}
          </div>
          <div className="card table-card">
            <table className="data-table matrix-table">
              <thead>
                <tr>
                  <th>组织</th>
                  {policyKeys.map((k) => (
                    <th key={k} className="center small">{policyLabel(k)}</th>
                  ))}
                  <th>基线得分</th>
                </tr>
              </thead>
              <tbody>
                {matrix.orgs.length === 0 ? (
                  <tr><td colSpan={policyKeys.length + 2} className="muted center">实例内暂无组织</td></tr>
                ) : (
                  matrix.orgs.map((org) => (
                    <tr key={org.org_id}>
                      <td>
                        <div className="strong">{org.name}</div>
                        <div className="muted small">{org.member_count} 成员 · {org.kind}</div>
                      </td>
                      {policyKeys.map((key) => {
                        const check = org.checks.find((c) => c.policy_key === key);
                        const state = org.policies[key];
                        if (!check) return <td key={key} className="center">-</td>;
                        return (
                          <td key={key} className="center" title={`${check.detail}${state ? ` (当前值: ${JSON.stringify(state.value)})` : ""}`}>
                            {check.compliant ? (
                              <span className="badge badge-ok" aria-label={`${key} 合规`}>✓</span>
                            ) : (
                              <span className="badge badge-danger" aria-label={`${key} 不合规`}>✗</span>
                            )}
                            {!state?.configured && <div className="muted small">未配置</div>}
                          </td>
                        );
                      })}
                      <td>
                        <span className={org.compliant ? "text-ok strong" : "text-danger strong"}>{org.score_pct}%</span>
                        <div className="small muted">{org.compliant ? "达标" : "待整改"}</div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          <div className="card">
            <h3>基线判定规则</h3>
            <ul className="muted small">
              {matrix.baseline_rules.map((r) => (
                <li key={r.policy_key}>
                  <strong>{policyLabel(r.policy_key)}</strong>：{r.rule}
                  {r.required_for_baseline ? "（计入基线达标判定）" : "（参考项，不计入达标判定）"}
                </li>
              ))}
            </ul>
          </div>
        </>
      )}
    </div>
  );
}

function DiagnosticsPanel() {
  const { client, handleError } = useSession();
  const [diag, setDiag] = useState<Diagnostics | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!client) return;
    try {
      const res = await client.diagnostics();
      setDiag(res);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    }
  }, [client, handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div>
      <ErrorBanner message={error} />
      <div className="header-actions" style={{ marginBottom: 12 }}>
        <button type="button" className="btn" onClick={() => void load()}>刷新诊断</button>
      </div>
      {diag && (
        <div className="grid-2">
          <div className="card">
            <h2>系统保留窗口</h2>
            <dl className="kv-list">
              <div>
                <dt>同步 Oplog 保留天数</dt>
                <dd>
                  {diag.retention.oplog_retention_days} 天{" "}
                  <StatusBadge
                    status={diag.retention.oplog_cleanup_enabled ? "active" : "unknown"}
                    label={diag.retention.oplog_cleanup_enabled ? "自动清理已开启" : "0 = 不自动清理"}
                  />
                </dd>
              </div>
              <div>
                <dt>审计事件保留天数</dt>
                <dd>
                  {diag.retention.events_retention_days} 天{" "}
                  <StatusBadge
                    status={diag.retention.audit_cleanup_enabled ? "active" : "unknown"}
                    label={diag.retention.audit_cleanup_enabled ? "自动清理已开启" : "0 = 不自动清理"}
                  />
                </dd>
              </div>
              <div>
                <dt>备份最大保留版本数</dt>
                <dd>{diag.retention.backup_max_versions === 0 ? "不限 (0)" : diag.retention.backup_max_versions}</dd>
              </div>
              <div>
                <dt>单备份上传字节上限</dt>
                <dd>{diag.retention.max_backup_bytes.toLocaleString()} B</dd>
              </div>
              <div>
                <dt>已清理 Oplog / 审计计数</dt>
                <dd>
                  {diag.metrics.sync_ops_pruned.toLocaleString()} / {diag.metrics.events_pruned.toLocaleString()}
                </dd>
              </div>
            </dl>
          </div>

          <div className="card">
            <h2>通知通道状态</h2>
            <dl className="kv-list">
              <div>
                <dt>Herald 网关</dt>
                <dd>
                  <StatusBadge status={diag.notification_channels.herald.configured ? "active" : "suspended"} label={diag.notification_channels.herald.configured ? "已配置" : "未配置（仅内存台账）"} />
                  {diag.notification_channels.herald.endpoint && (
                    <div className="small muted">
                      <code>{diag.notification_channels.herald.endpoint}</code> · 渠道 {diag.notification_channels.herald.channels.join(", ") || "默认"} · 密钥{" "}
                      {diag.notification_channels.herald.api_key_configured ? "已配置" : "未配置"}
                    </div>
                  )}
                </dd>
              </div>
              <div>
                <dt>SMTP 邮件流</dt>
                <dd>
                  <StatusBadge status="warn" label="MT-RT-001 待实现" />
                  <div className="small muted">
                    环境变量 HOST：{diag.notification_channels.smtp.configured ? diag.notification_channels.smtp.host : "未设置"}
                    {diag.notification_channels.smtp.port ? `:${diag.notification_channels.smtp.port}` : ""}
                  </div>
                </dd>
              </div>
              <div>
                <dt>OIDC Provider</dt>
                <dd>
                  <StatusBadge status={diag.notification_channels.oidc.configured ? "active" : "suspended"} label={diag.notification_channels.oidc.configured ? "已启用" : "未启用"} />
                  {diag.notification_channels.oidc.issuer && <div className="small muted"><code>{diag.notification_channels.oidc.issuer}</code></div>}
                  {diag.notification_channels.oidc.auto_approve && (
                    <div className="small text-danger">警告：PERSONA_OIDC_AUTO_APPROVE 已开启，不建议多租户开启</div>
                  )}
                </dd>
              </div>
            </dl>
            <h3>管理鉴权态势</h3>
            <ul className="muted small">
              <li>令牌轨（PERSONA_ADMIN_TOKEN）：{diag.admin_security.token_rail_configured ? "已配置" : "未配置"}</li>
              <li>环境白名单条目数：{diag.admin_security.env_allowlist_count}</li>
              <li>数据库 Super-Admin 账号数：{diag.admin_security.db_super_admin_count}</li>
              <li>设备令牌鉴权：{diag.device_auth.configured ? `已启用（${diag.device_auth.device_token_count} 个令牌）` : "未启用"}</li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

export function SecurityCenterPage() {
  const [tab, setTab] = useState<"audit" | "alerts" | "compliance" | "diagnostics">("audit");
  return (
    <section aria-label="安全与合规中心">
      <div className="page-header">
        <div>
          <h1>安全与合规中心</h1>
          <p className="muted">全实例与分组织审计检索、JSON / CSV / SIEM 导出、异常告警、策略合规矩阵与系统诊断</p>
        </div>
      </div>
      <div className="tab-bar">
        <button type="button" className={`tab ${tab === "audit" ? "tab-active" : ""}`} onClick={() => setTab("audit")}>审计日志浏览器</button>
        <button type="button" className={`tab ${tab === "alerts" ? "tab-active" : ""}`} onClick={() => setTab("alerts")}>异常登录告警</button>
        <button type="button" className={`tab ${tab === "compliance" ? "tab-active" : ""}`} onClick={() => setTab("compliance")}>策略合规矩阵</button>
        <button type="button" className={`tab ${tab === "diagnostics" ? "tab-active" : ""}`} onClick={() => setTab("diagnostics")}>保留窗口与通知诊断</button>
      </div>
      {tab === "audit" && <AuditBrowser />}
      {tab === "alerts" && <AnomalyAlertsPanel />}
      {tab === "compliance" && <CompliancePanel />}
      {tab === "diagnostics" && <DiagnosticsPanel />}
    </section>
  );
}
