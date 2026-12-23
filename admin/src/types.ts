export interface Overview {
  accounts_total: number;
  accounts_locked: number;
  orgs_total: number;
  orgs_suspended: number;
  org_members_total: number;
  sync_oplog_rows: number;
  backups_total: number;
  backup_bytes: number;
  org_attachments_total: number;
  org_attachment_bytes: number;
  audit_events_total: number;
  uptime_seconds: number;
}

export interface AdminOrg {
  id: string;
  name: string;
  kind: string;
  status: string;
  seats_limit: number;
  collections_limit: number;
  storage_quota_bytes: number;
  key_epoch: number;
  members_live: number;
  collections_live: number;
  attachment_bytes: number;
  created_at: string;
}

export interface AdminUser {
  id: string;
  username: string;
  display_name: string | null;
  status: string;
  created_at: string;
  last_login_at: string | null;
  is_super_admin: boolean;
}

export interface UserDevice {
  id: string;
  device_id: string;
  device_name: string;
  status: string;
  authorized_by: string | null;
  authorized_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface AdminPolicySet {
  registration_mode: string;
  registration_allowed_domains: string[];
  registration_invite_code: string;
}

export interface SuperAdminEntry {
  account_id: string;
  username: string;
  status: string;
  source: string;
}

export interface SuperAdminsResponse {
  super_admins: SuperAdminEntry[];
  env_allowlist: string[];
}

export interface AuditEvent {
  id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  user_id: string | null;
  success: boolean;
  error_message: string | null;
  metadata: string;
  client_timestamp: string;
  received_at: string;
}

export interface OrgEvent {
  id: string;
  org_id: string;
  actor_account_id: string | null;
  event_type: string;
  target_type: string | null;
  target_id: string | null;
  payload: string | null;
  created_at: string;
  source: string;
}

export interface LoginEvent {
  device: string;
  success: boolean;
  ip: string;
  geo: string;
  at_ms: number;
  new_device: boolean;
  tier: "info" | "notice" | "alert";
}

export interface DeviceRecord {
  device: string;
  first_seen_ms: number;
  last_seen_ms: number;
  last_ip: string;
  last_geo: string;
  geo_counts: Record<string, number>;
  ok_count: number;
  fail_count: number;
  failures: number[];
}

export interface LoginWatchData {
  devices: DeviceRecord[];
  events: LoginEvent[];
}

export interface PolicyStateValue {
  configured: boolean;
  enabled: boolean;
  value: unknown;
}

export interface ComplianceCheck {
  policy_key: string;
  required_for_baseline: boolean;
  compliant: boolean;
  detail: string;
}

export interface ComplianceOrgRow {
  org_id: string;
  name: string;
  kind: string;
  status: string;
  member_count: number;
  policies: Record<string, PolicyStateValue>;
  checks: ComplianceCheck[];
  compliant: boolean;
  score_pct: number;
}

export interface ComplianceMatrix {
  baseline_rules: Array<{
    policy_key: string;
    required_for_baseline: boolean;
    rule: string;
  }>;
  summary: {
    orgs_total: number;
    orgs_compliant: number;
    orgs_non_compliant: number;
    policy_coverage: Record<string, number>;
    truncated: boolean;
  };
  instance_registration: {
    registration_mode: string;
    allowed_domains_count: number;
    invite_code_configured: boolean;
  };
  orgs: ComplianceOrgRow[];
}

export interface Diagnostics {
  database: { engine: string };
  uptime_seconds: number;
  retention: {
    oplog_retention_days: number;
    events_retention_days: number;
    oplog_cleanup_enabled: boolean;
    audit_cleanup_enabled: boolean;
    backup_max_versions: number;
    max_backup_bytes: number;
  };
  metrics: {
    http_requests_total: number;
    http_5xx_total: number;
    events_ingested: number;
    events_duplicates: number;
    events_rejected: number;
    events_pruned: number;
    sync_ops_pruned: number;
    backups_created: number;
    backups_deleted: number;
  };
  notification_channels: {
    herald: {
      configured: boolean;
      endpoint: string | null;
      channels: string[];
      api_key_configured: boolean;
    };
    smtp: {
      configured: boolean;
      host: string | null;
      port: number | null;
      from: string | null;
      password_configured: boolean;
      delivery_implemented: boolean;
      note: string;
    };
    oidc: {
      configured: boolean;
      issuer: string | null;
      auto_approve: boolean;
    };
  };
  admin_security: {
    token_rail_configured: boolean;
    env_allowlist_count: number;
    db_super_admin_count: number;
  };
  device_auth: { configured: boolean; device_token_count: number };
  login_watch: {
    tracked_devices: number;
    recent_events: number;
    alerts_24h: number;
    notices_24h: number;
  };
}

export type ExportFormat = "csv" | "json" | "siem";
