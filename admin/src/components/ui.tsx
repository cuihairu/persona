import type { ReactNode } from "react";

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const tone = (() => {
    switch (status) {
      case "active":
      case "authorized":
      case "confirmed":
      case "ok":
        return "badge-ok";
      case "suspended":
      case "locked":
      case "revoked":
      case "error":
        return "badge-danger";
      case "invited":
      case "accepted":
      case "pending_recovery":
      case "warn":
        return "badge-warn";
      default:
        return "badge-neutral";
    }
  })();
  return <span className={`badge ${tone}`}>{label ?? status}</span>;
}

export function TierBadge({ tier }: { tier: "info" | "notice" | "alert" }) {
  if (tier === "alert") return <span className="badge badge-danger">ALERT</span>;
  if (tier === "notice") return <span className="badge badge-warn">NOTICE</span>;
  return <span className="badge badge-neutral">INFO</span>;
}

export function StatCard({
  title,
  value,
  hint,
  tone = "default",
}: {
  title: string;
  value: ReactNode;
  hint?: string;
  tone?: "default" | "warn" | "danger" | "ok";
}) {
  return (
    <div className={`stat-card stat-${tone}`}>
      <div className="stat-title">{title}</div>
      <div className="stat-value">{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

export function UsageBar({ used, limit, label }: { used: number; limit: number; label: string }) {
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const level = pct >= 90 ? "bar-danger" : pct >= 75 ? "bar-warn" : "bar-ok";
  return (
    <div className="usage" title={limit > 0 ? `${pct}%` : "未设置配额（0 = 不限）"}>
      <div className="usage-text">
        {label}
        {limit > 0 && <span className="muted"> · {pct}%</span>}
      </div>
      {limit > 0 && (
        <div className="progress-track">
          <div className={`progress-fill ${level}`} style={{ width: `${pct}%` }} />
        </div>
      )}
    </div>
  );
}

export function ErrorBanner({
  message,
  onDismiss,
}: {
  message: string | null;
  onDismiss?: () => void;
}) {
  if (!message) return null;
  return (
    <div className="alert alert-error" role="alert">
      <span>{message}</span>
      {onDismiss && (
        <button type="button" className="btn-link" onClick={onDismiss}>
          关闭
        </button>
      )}
    </div>
  );
}

export function FeedbackBanner({
  message,
  onDismiss,
}: {
  message: string | null;
  onDismiss?: () => void;
}) {
  if (!message) return null;
  return (
    <div className="alert alert-ok" role="status">
      <span>{message}</span>
      {onDismiss && (
        <button type="button" className="btn-link" onClick={onDismiss}>
          关闭
        </button>
      )}
    </div>
  );
}

export const POLICY_LABELS: Record<string, string> = {
  require_passkey_or_2fa: "强制 Passkey / 2FA",
  disable_personal_export: "禁止个人库导出",
  min_password_strength: "最低密码强度 (≥3)",
  session_timeout_mins: "会话超时时长 (≤24h)",
  allow_org_password_reset: "组织协助密码重置 (DR-6)",
};

export function policyLabel(key: string): string {
  return POLICY_LABELS[key] ?? key;
}

export function orgKindLabel(kind: string): string {
  switch (kind) {
    case "family":
      return "家庭";
    case "team":
      return "团队";
    case "enterprise":
      return "公司";
    default:
      return kind;
  }
}
