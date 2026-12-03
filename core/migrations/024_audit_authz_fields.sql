-- Migration 024: 授权裁决的结构化审计字段（V1-AUDIT-001）。
-- principal：裁决调用方主体标签（"local_session" / "connect_token:<指纹>" /
-- "agent_key:<凭据id>"；不落 token 明文与密钥材料；NULL = 结构化裁决之前的旧行）。
-- reason：裁决理由（拒绝/需交互的原因串；NULL = 放行未注记或旧行）。
-- 两列均可空，旧行无需回填；新事件可标识主体、分身（既有 identity_id）、
-- 动作、资源（既有 resource_type/resource_id）与理由。判定读取方为
-- AuditLogRepository（行映射按列名，ALTER 追加位置无关）。

ALTER TABLE audit_logs ADD COLUMN principal TEXT;
ALTER TABLE audit_logs ADD COLUMN reason TEXT;

CREATE INDEX idx_audit_logs_principal ON audit_logs(principal);
