import { useCallback, useEffect, useState } from "react";
import type { ComplianceMatrix, Diagnostics, Overview } from "../types";
import { formatBytes, formatUptime } from "../utils/format";
import { ErrorBanner, StatCard, UsageBar } from "../components/ui";
import { useSession } from "../auth/session";

export function OverviewPage({ onNavigate }: { onNavigate?: (page: string) => void }) {
  const { client, handleError } = useSession();
  const [overview, setOverview] = useState<Overview | null>(null);
  const [diag, setDiag] = useState<Diagnostics | null>(null);
  const [matrix, setMatrix] = useState<ComplianceMatrix | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const refresh = useCallback(async () => {
    if (!client) return;
    try {
      const [ov, dg, mx] = await Promise.all([
        client.overview(),
        client.diagnostics(),
        client.complianceMatrix(),
      ]);
      setOverview(ov);
      setDiag(dg);
      setMatrix(mx);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    } finally {
      setLoading(false);
    }
  }, [client, handleError]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => void refresh(), 30_000);
    return () => window.clearInterval(id);
  }, [autoRefresh, refresh]);

  return (
    <section aria-label="企业总览">
      <div className="page-header">
        <div>
          <h1>实例总览与资源健康度</h1>
          <p className="muted">多租户账号、组织、存储与审计健康实时指标（数据源：/admin/overview + /admin/diagnostics）</p>
        </div>
        <div className="header-actions">
          <label className="inline-check">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />
            自动刷新 (30s)
          </label>
          <button type="button" className="btn" onClick={() => void refresh()}>
            立即刷新
          </button>
        </div>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError(null)} />
      {loading && !overview ? <p className="muted">正在加载实例指标…</p> : null}

      {overview && (
        <>
          <div className="stat-grid">
            <StatCard
              title="账号总数"
              value={overview.accounts_total}
              hint={`锁定账号：${overview.accounts_locked}`}
              tone={overview.accounts_locked > 0 ? "warn" : "default"}
            />
            <StatCard
              title="组织总数"
              value={overview.orgs_total}
              hint={`冻结组织：${overview.orgs_suspended}`}
              tone={overview.orgs_suspended > 0 ? "warn" : "default"}
            />
            <StatCard title="在册组织成员关系" value={overview.org_members_total} hint="不含已撤销成员" />
            <StatCard
              title="审计事件总量"
              value={overview.audit_events_total.toLocaleString()}
              hint={`同步 Oplog 行数：${overview.sync_oplog_rows.toLocaleString()}`}
            />
            <StatCard
              title="加密备份存储"
              value={formatBytes(overview.backup_bytes)}
              hint={`${overview.backups_total} 份备份`}
            />
            <StatCard
              title="组织附件存储"
              value={formatBytes(overview.org_attachment_bytes)}
              hint={`${overview.org_attachments_total} 个附件`}
            />
            <StatCard
              title="进程运行时长"
              value={formatUptime(overview.uptime_seconds)}
              hint={diag ? `数据库引擎：${diag.database.engine}` : undefined}
            />
            <StatCard
              title="24h 登录异常"
              value={diag ? diag.login_watch.alerts_24h + diag.login_watch.notices_24h : 0}
              hint={
                diag
                  ? `ALERT ${diag.login_watch.alerts_24h} / NOTICE ${diag.login_watch.notices_24h}`
                  : undefined
              }
              tone={
                diag && diag.login_watch.alerts_24h > 0
                  ? "danger"
                  : diag && diag.login_watch.notices_24h > 0
                    ? "warn"
                    : "ok"
              }
            />
          </div>

          <div className="grid-2">
            <div className="card">
              <h2>服务负载与清理任务</h2>
              {diag && (
                <dl className="kv-list">
                  <div>
                    <dt>HTTP 请求总量</dt>
                    <dd>{diag.metrics.http_requests_total.toLocaleString()}</dd>
                  </div>
                  <div>
                    <dt>HTTP 5xx 错误</dt>
                    <dd className={diag.metrics.http_5xx_total > 0 ? "text-danger" : ""}>
                      {diag.metrics.http_5xx_total}
                    </dd>
                  </div>
                  <div>
                    <dt>审计入库 / 拒绝 / 去重</dt>
                    <dd>
                      {diag.metrics.events_ingested} / {diag.metrics.events_rejected} /{" "}
                      {diag.metrics.events_duplicates}
                    </dd>
                  </div>
                  <div>
                    <dt>保留策略清理（事件 / Oplog）</dt>
                    <dd>
                      {diag.metrics.events_pruned} / {diag.metrics.sync_ops_pruned}
                    </dd>
                  </div>
                  <div>
                    <dt>备份创建 / 删除（计数器）</dt>
                    <dd>
                      {diag.metrics.backups_created} / {diag.metrics.backups_deleted}
                    </dd>
                  </div>
                </dl>
              )}
            </div>

            <div className="card">
              <h2>组织安全基线合规</h2>
              {matrix && (
                <>
                  <p>
                    <strong>{matrix.summary.orgs_compliant}</strong> /{" "}
                    {matrix.summary.orgs_total} 个组织满足实例安全基线（{" "}
                    {matrix.summary.orgs_non_compliant} 个待整改）
                  </p>
                  <UsageBar
                    used={matrix.summary.orgs_compliant}
                    limit={matrix.summary.orgs_total || 1}
                    label={`达标率 ${
                      matrix.summary.orgs_total
                        ? Math.round((matrix.summary.orgs_compliant / matrix.summary.orgs_total) * 100)
                        : 100
                    }%`}
                  />
                  <p className="muted small">
                    实例注册策略：{matrix.instance_registration.registration_mode} · 域名白名单{" "}
                    {matrix.instance_registration.allowed_domains_count} 项
                  </p>
                  {onNavigate && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onNavigate("security")}
                    >
                      查看合规矩阵与诊断 →
                    </button>
                  )}
                </>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
