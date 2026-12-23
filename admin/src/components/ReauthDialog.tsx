import { useState } from "react";
import type { FormEvent } from "react";

export interface ReauthDialogProps {
  onSubmit: (credential: string) => void;
  onCancel: () => void;
}

/**
 * High-risk step-up dialog (`X-Admin-Reauth`).
 * - Token rail: enter PERSONA_ADMIN_TOKEN again.
 * - Passkey Super-Admin rail: enter the fresh Passkey session token.
 * The input value lives only in component state and is discarded on close.
 */
export function ReauthDialog({ onSubmit, onCancel }: ReauthDialogProps) {
  const [value, setValue] = useState("");

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = value.trim();
    if (trimmed) onSubmit(trimmed);
  };

  return (
    <div className="modal-backdrop" role="presentation" onClick={onCancel}>
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="reauth-title"
        onClick={(e) => e.stopPropagation()}
      >
        <h2 id="reauth-title">高危操作强制重认证</h2>
        <p className="muted">
          此操作将修改实例或租户状态并写入审计。请重呈管理员令牌（PERSONA_ADMIN_TOKEN）或新鲜
          Passkey 会话令牌（5 分钟内签发）。
        </p>
        <form onSubmit={handleSubmit}>
          <label className="field">
            <span>重认证凭据（X-Admin-Reauth）</span>
            <input
              type="password"
              autoFocus
              autoComplete="off"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="输入凭据…"
            />
          </label>
          <div className="modal-actions">
            <button type="button" className="btn btn-ghost" onClick={onCancel}>
              取消
            </button>
            <button type="submit" className="btn btn-danger" disabled={!value.trim()}>
              确认并执行
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
