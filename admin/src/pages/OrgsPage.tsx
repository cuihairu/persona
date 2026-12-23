import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import type { AdminOrg } from "../types";
import { formatQuota } from "../utils/format";
import { useSession } from "../auth/session";
import {
  ErrorBanner,
  FeedbackBanner,
  StatusBadge,
  UsageBar,
  orgKindLabel,
} from "../components/ui";

function QuotaModal({
  org,
  onClose,
  onSaved,
}: {
  org: AdminOrg;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const { client, handleError } = useSession();
  const [seats, setSeats] = useState(String(org.seats_limit));
  const [collections, setCollections] = useState(String(org.collections_limit));
  const [storageMib, setStorageMib] = useState(String(Math.round(org.storage_quota_bytes / (1024 * 1024))));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!client) return;
    const seatsN = Number(seats);
    const colN = Number(collections);
    const mibN = Number(storageMib);
    if ([seatsN, colN, mibN].some((n) => !Number.isFinite(n) || n < 0)) {
      setError("配额必须为非负整数（0 表示不限）");
      return;
    }
    setBusy(true);
    try {
      await client.updateOrgQuota(org.id, {
        seats_limit: Math.round(seatsN),
        collections_limit: Math.round(colN),
        storage_quota_bytes: Math.round(mibN) * 1024 * 1024,
      });
      await onSaved();
      onClose();
    } catch (err) {
      setError(handleError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="quota-title" onClick={(e) => e.stopPropagation()}>
        <h2 id="quota-title">调整组织配额 — {org.name}</h2>
        <p className="muted small">当前用量：{org.members_live} 成员 / {org.collections_live} 集合。0 表示不限配额。</p>
        <ErrorBanner message={error} />
        <form onSubmit={submit}>
          <label className="field">
            <span>席位上限（seats_limit，当前已用 {org.members_live}）</span>
            <input type="number" min={0} value={seats} onChange={(e) => setSeats(e.target.value)} />
          </label>
          <label className="field">
            <span>集合上限（collections_limit，当前已用 {org.collections_live}）</span>
            <input type="number" min={0} value={collections} onChange={(e) => setCollections(e.target.value)} />
          </label>
          <label className="field">
            <span>存储配额（MiB，0 = 不限）</span>
            <input type="number" min={0} value={storageMib} onChange={(e) => setStorageMib(e.target.value)} />
          </label>
          <div className="modal-actions">
            <button type="button" className="btn btn-ghost" onClick={onClose}>取消</button>
            <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? "保存中…" : "保存配额"}</button>
          </div>
        </form>
      </div>
    </div>
  );
}

function DecommissionModal({
  org,
  onClose,
  onDone,
}: {
  org: AdminOrg;
  onClose: () => void;
  onDone: (msg: string) => Promise<void>;
}) {
  const { client, requestStepUp, handleError } = useSession();
  const [confirmName, setConfirmName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!client || confirmName !== org.name) return;
    setBusy(true);
    setError(null);
    try {
      const reauth = await requestStepUp();
      await client.decommissionOrg(org.id, confirmName, reauth);
      await onDone(`组织「${org.name}」已注销，租户数据与附件/备份密文文件已清除，审计摘要已归档。`);
      onClose();
    } catch (err) {
      setError(handleError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="decom-title" onClick={(e) => e.stopPropagation()}>
        <h2 id="decom-title" className="text-danger">注销组织（不可恢复）</h2>
        <div className="alert alert-error">
          注销将永久删除组织「{org.name}」的成员、集合、分组、策略、审计子表事件、组织库同步密文、组织附件与组织备份（含磁盘密文文件）。
          仅实例审计流保留本次注销摘要。
        </div>
        <ErrorBanner message={error} />
        <form onSubmit={submit}>
          <label className="field">
            <span>请输入组织完整名称以确认：<strong>{org.name}</strong></span>
            <input
              type="text"
              value={confirmName}
              onChange={(e) => setConfirmName(e.target.value)}
              placeholder={org.name}
              autoComplete="off"
            />
          </label>
          <div className="modal-actions">
            <button type="button" className="btn btn-ghost" onClick={onClose}>取消</button>
            <button type="submit" className="btn btn-danger" disabled={confirmName !== org.name || busy}>
              {busy ? "执行中…" : "注销并彻底清除"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function OrgsPage() {
  const { client, requestStepUp, handleError } = useSession();
  const [orgs, setOrgs] = useState<AdminOrg[]>([]);
  const [kind, setKind] = useState("all");
  const [status, setStatus] = useState("all");
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [quotaOrg, setQuotaOrg] = useState<AdminOrg | null>(null);
  const [decomOrg, setDecomOrg] = useState<AdminOrg | null>(null);

  const load = useCallback(async () => {
    if (!client) return;
    try {
      const res = await client.orgs();
      setOrgs(res.orgs);
      setError(null);
    } catch (err) {
      setError(handleError(err));
    } finally {
      setLoading(false);
    }
  }, [client, handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  const toggleSuspend = async (org: AdminOrg) => {
    if (!client) return;
    setError(null);
    try {
      const action = org.status === "suspended" ? "unsuspend" : "suspend";
      const reauth = await requestStepUp();
      await client.setOrgStatus(org.id, action, reauth);
      setFeedback(action === "suspend" ? `已冻结组织「${org.name}」（成员 API 立即 403）` : `已恢复组织「${org.name}」`);
      await load();
    } catch (err) {
      if ((err as Error)?.message !== "已取消重认证，操作未执行") setError(handleError(err));
    }
  };

  const filtered = orgs.filter((o) => {
    if (kind !== "all" && o.kind !== kind) return false;
    if (status !== "all" && o.status !== status) return false;
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      return o.name.toLowerCase().includes(q) || o.id.toLowerCase().includes(q);
    }
    return true;
  });

  return (
    <section aria-label="组织管理">
      <div className="page-header">
        <div>
          <h1>租户与组织治理</h1>
          <p className="muted">家庭 / 团队 / 公司组织的席位、集合、存储配额、密钥轮换代数（key_epoch）与生命周期管理</p>
        </div>
        <button type="button" className="btn" onClick={() => void load()}>刷新</button>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError(null)} />
      <FeedbackBanner message={feedback} onDismiss={() => setFeedback(null)} />

      <div className="filter-bar card">
        <label>
          类型
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="all">全部类型</option>
            <option value="family">家庭 (family)</option>
            <option value="team">团队 (team)</option>
            <option value="enterprise">公司 (enterprise)</option>
          </select>
        </label>
        <label>
          状态
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="all">全部状态</option>
            <option value="active">正常 (active)</option>
            <option value="suspended">已冻结 (suspended)</option>
          </select>
        </label>
        <label className="grow">
          搜索名称或 ID
          <input type="text" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="组织名称 / UUID…" />
        </label>
      </div>

      <div className="card table-card">
        {loading ? (
          <p className="muted">加载组织中…</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>组织</th>
                <th>状态 / Epoch</th>
                <th>席位与集合</th>
                <th>存储用量</th>
                <th className="right">操作</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted center">没有符合条件的组织</td>
                </tr>
              ) : (
                filtered.map((org) => (
                  <tr key={org.id}>
                    <td>
                      <div className="strong">{org.name}</div>
                      <div className="muted small">
                        {orgKindLabel(org.kind)} · <code>{org.id.slice(0, 8)}</code>
                      </div>
                    </td>
                    <td>
                      <StatusBadge status={org.status} label={org.status === "suspended" ? "已冻结" : "正常"} />
                      <div className="small muted" style={{ marginTop: 4 }} title="移除成员触发的 org_key 轮换代数">
                        key_epoch: <strong>{org.key_epoch}</strong>
                      </div>
                    </td>
                    <td>
                      <UsageBar
                        used={org.members_live}
                        limit={org.seats_limit}
                        label={`席位 ${formatQuota(org.seats_limit, org.members_live)}`}
                      />
                      <UsageBar
                        used={org.collections_live}
                        limit={org.collections_limit}
                        label={`集合 ${formatQuota(org.collections_limit, org.collections_live)}`}
                      />
                    </td>
                    <td>
                      <UsageBar
                        used={org.attachment_bytes}
                        limit={org.storage_quota_bytes}
                        label={formatQuota(org.storage_quota_bytes, org.attachment_bytes, true)}
                      />
                    </td>
                    <td className="right actions-cell">
                      <button type="button" className="btn btn-sm" onClick={() => setQuotaOrg(org)}>配额</button>{" "}
                      <button type="button" className="btn btn-sm btn-warn" onClick={() => void toggleSuspend(org)}>
                        {org.status === "suspended" ? "解冻" : "冻结"}
                      </button>{" "}
                      <button type="button" className="btn btn-sm btn-danger" onClick={() => setDecomOrg(org)}>注销</button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        )}
      </div>

      {quotaOrg && (
        <QuotaModal org={quotaOrg} onClose={() => setQuotaOrg(null)} onSaved={load} />
      )}
      {decomOrg && (
        <DecommissionModal
          org={decomOrg}
          onClose={() => setDecomOrg(null)}
          onDone={async (msg) => {
            setFeedback(msg);
            await load();
          }}
        />
      )}
    </section>
  );
}
