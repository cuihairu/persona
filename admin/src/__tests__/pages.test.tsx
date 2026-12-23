import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { SessionProvider } from "../auth/session";
import { RequireAdmin } from "../auth/RequireAdmin";
import { OrgsPage } from "../pages/OrgsPage";
import { UsersPage } from "../pages/UsersPage";
import { PoliciesPage } from "../pages/PoliciesPage";
import { SecurityCenterPage } from "../pages/SecurityCenterPage";
import { OverviewPage } from "../pages/OverviewPage";
import { installFetchMock } from "./testUtils";
import type { RecordedCall } from "./testUtils";

const SESSION_KEY = "persona.admin.session.v1";

const OVERVIEW = {
  accounts_total: 5,
  accounts_locked: 1,
  orgs_total: 2,
  orgs_suspended: 0,
  org_members_total: 8,
  sync_oplog_rows: 40,
  backups_total: 3,
  backup_bytes: 4096,
  org_attachments_total: 1,
  org_attachment_bytes: 2048,
  audit_events_total: 100,
  uptime_seconds: 3661,
};

const ORG1 = {
  id: "org-1111-2222",
  name: "研发公司",
  kind: "enterprise",
  status: "active",
  seats_limit: 20,
  collections_limit: 10,
  storage_quota_bytes: 104857600,
  key_epoch: 3,
  members_live: 6,
  collections_live: 4,
  attachment_bytes: 2097152,
  created_at: "2026-12-01T00:00:00.000Z",
};

const ORG2 = {
  ...ORG1,
  id: "org-3333-4444",
  name: "家庭库",
  kind: "family",
  seats_limit: 5,
  members_live: 3,
};

const USER1 = {
  id: "acct-user-1",
  username: "alice@corp.example",
  display_name: "Alice",
  status: "active",
  created_at: "2026-12-01T00:00:00Z",
  last_login_at: "2026-12-23T01:00:00Z",
  is_super_admin: false,
};

const DIAG = {
  database: { engine: "sqlite" },
  uptime_seconds: 3661,
  retention: {
    oplog_retention_days: 7,
    events_retention_days: 90,
    oplog_cleanup_enabled: true,
    audit_cleanup_enabled: true,
    backup_max_versions: 5,
    max_backup_bytes: 268435456,
  },
  metrics: {
    http_requests_total: 120,
    http_5xx_total: 0,
    events_ingested: 90,
    events_duplicates: 2,
    events_rejected: 1,
    events_pruned: 4,
    sync_ops_pruned: 10,
    backups_created: 3,
    backups_deleted: 0,
  },
  notification_channels: {
    herald: { configured: false, endpoint: null, channels: [], api_key_configured: false },
    smtp: {
      configured: false,
      host: null,
      port: null,
      from: null,
      password_configured: false,
      delivery_implemented: false,
      note: "",
    },
    oidc: { configured: true, issuer: "https://vault.example.com", auto_approve: false },
  },
  admin_security: { token_rail_configured: true, env_allowlist_count: 0, db_super_admin_count: 1 },
  device_auth: { configured: true, device_token_count: 1 },
  login_watch: { tracked_devices: 4, recent_events: 12, alerts_24h: 1, notices_24h: 2 },
};

const MATRIX = {
  baseline_rules: [
    { policy_key: "require_passkey_or_2fa", required_for_baseline: true, rule: "enabled and value = true" },
    { policy_key: "disable_personal_export", required_for_baseline: true, rule: "enabled and value = true" },
    { policy_key: "min_password_strength", required_for_baseline: true, rule: "enabled and value >= 3" },
    { policy_key: "session_timeout_mins", required_for_baseline: true, rule: "enabled and 1 <= value <= 1440" },
    { policy_key: "allow_org_password_reset", required_for_baseline: false, rule: "optional" },
  ],
  summary: {
    orgs_total: 2,
    orgs_compliant: 1,
    orgs_non_compliant: 1,
    policy_coverage: { require_passkey_or_2fa: 1 },
    truncated: false,
  },
  instance_registration: { registration_mode: "open", allowed_domains_count: 0, invite_code_configured: false },
  orgs: [
    {
      org_id: ORG1.id,
      name: ORG1.name,
      kind: "enterprise",
      status: "active",
      member_count: 6,
      compliant: true,
      score_pct: 100,
      policies: {},
      checks: MATRIX_RULE_CHECKS(true),
    },
    {
      org_id: ORG2.id,
      name: ORG2.name,
      kind: "family",
      status: "active",
      member_count: 3,
      compliant: false,
      score_pct: 25,
      policies: {},
      checks: MATRIX_RULE_CHECKS(false),
    },
  ],
};

function MATRIX_RULE_CHECKS(compliant: boolean) {
  return [
    "require_passkey_or_2fa",
    "disable_personal_export",
    "min_password_strength",
    "session_timeout_mins",
  ].map((k) => ({
    policy_key: k,
    required_for_baseline: true,
    compliant: compliant || k === "disable_personal_export",
    detail: "rule",
  }));
}

let policiesState = {
  registration_mode: "open",
  registration_allowed_domains: [] as string[],
  registration_invite_code: "invite-seed-xyz",
};

function installAdminMock(): RecordedCall[] {
  return installFetchMock((url, method, _headers, body) => {
    const u = new URL(url, "http://localhost");
    const p = u.pathname;
    if (p === "/api/v1/admin/overview" && method === "GET") return { status: 200, body: OVERVIEW };
    if (p === "/api/v1/admin/diagnostics" && method === "GET") return { status: 200, body: DIAG };
    if (p === "/api/v1/admin/compliance/matrix" && method === "GET") return { status: 200, body: MATRIX };
    if (p === "/api/v1/admin/orgs" && method === "GET") return { status: 200, body: { orgs: [ORG1, ORG2] } };
    if (p.endsWith("/decommission") && method === "POST") {
      return { status: 200, body: { decommissioned: p.split("/")[4] } };
    }
    if (p.endsWith("/suspend") || p.endsWith("/unsuspend")) return { status: 204 };
    if (p.endsWith("/quota") && method === "PATCH") return { status: 204 };
    if (p === "/api/v1/admin/users" && method === "GET") {
      return { status: 200, body: { users: [USER1] } };
    }
    if (p === `/api/v1/admin/users/${USER1.id}/devices` && method === "GET") {
      return {
        status: 200,
        body: {
          devices: [
            {
              id: "row-1",
              device_id: "dev-laptop-1",
              device_name: "Alice's Laptop",
              status: "active",
              authorized_by: USER1.id,
              authorized_at: "2026-12-20T00:00:00Z",
              revoked_at: null,
              created_at: "2026-12-20T00:00:00Z",
            },
          ],
        },
      };
    }
    if (p.includes("/revoke") && method === "POST") return { status: 204 };
    if (p.endsWith("/lock") || p.endsWith("/unlock")) return { status: 204 };
    if (p === "/api/v1/admin/policies" && method === "GET") {
      return { status: 200, body: policiesState };
    }
    if (p.startsWith("/api/v1/admin/policies/") && method === "PUT") {
      const key = decodeURIComponent(p.split("/").pop()!);
      const value = (JSON.parse(body ?? "{}") as { value: unknown }).value;
      if (key === "registration_mode") policiesState.registration_mode = String(value);
      if (key === "registration_allowed_domains") policiesState.registration_allowed_domains = value as string[];
      if (key === "registration_invite_code") policiesState.registration_invite_code = String(value);
      return { status: 200, body: policiesState };
    }
    if (p === "/api/v1/admin/super-admins" && method === "GET") {
      return {
        status: 200,
        body: {
          super_admins: [
            { account_id: USER1.id, username: USER1.username, status: "active", source: "db" },
          ],
          env_allowlist: [],
        },
      };
    }
    if (p.startsWith("/api/v1/admin/super-admins/")) return { status: 204 };
    if (p === "/api/v1/admin/audit/export" && method === "GET") {
      const format = u.searchParams.get("format");
      if (format === "json") {
        return { status: 200, contentType: "application/json", rawBody: "[]" };
      }
      if (format === "siem") {
        return { status: 200, contentType: "application/x-ndjson", rawBody: '{"source":"audit_events"}\n' };
      }
      return { status: 200, contentType: "text/csv", rawBody: "id,action\n\"1\",\"admin.test\"\n" };
    }
    if (p === "/api/v1/admin/org-events/export" && method === "GET") {
      return { status: 200, contentType: "text/csv", rawBody: "id,org_id\n\"e1\",\"org\"\n" };
    }
    if (p === "/api/v1/admin/audit" && method === "GET") {
      return {
        status: 200,
        body: {
          events: [
            {
              id: "audit-1",
              action: "admin.policies.update",
              resource_type: "admin",
              resource_id: "registration_mode",
              user_id: "admin",
              success: true,
              error_message: null,
              metadata: '{"policy_key":"registration_mode"}',
              client_timestamp: "2026-12-23T01:00:00Z",
              received_at: "2026-12-23T01:00:01Z",
            },
          ],
          next_cursor: null,
        },
      };
    }
    if (p === "/api/v1/admin/org-events" && method === "GET") {
      return {
        status: 200,
        body: {
          events: [
            {
              id: "oe-1",
              org_id: ORG1.id,
              actor_account_id: USER1.id,
              event_type: "key_rotated",
              target_type: "organization",
              target_id: ORG1.id,
              payload: '{"epoch":3}',
              created_at: "2026-12-23T01:00:00.000Z",
              source: "org_events",
            },
          ],
          next_cursor: null,
        },
      };
    }
    if (p === "/api/v1/admin/login-watch" && method === "GET") {
      return {
        status: 200,
        body: {
          devices: [],
          events: [
            {
              device: "acct:acct-user-1:laptop",
              success: false,
              ip: "203.0.113.9",
              geo: "Unknown",
              at_ms: 1797000000000,
              new_device: true,
              tier: u.searchParams.get("anomalies_only") === "true" ? "alert" : "alert",
            },
          ],
        },
      };
    }
    return { status: 404, body: { error: { code: "absent", message: `unmocked ${method} ${p}` } } };
  });
}

beforeEach(() => {
  window.sessionStorage.clear();
  window.localStorage.clear();
  policiesState = {
    registration_mode: "open",
    registration_allowed_domains: [],
    registration_invite_code: "invite-seed-xyz",
  };
  window.sessionStorage.setItem(SESSION_KEY, JSON.stringify({ baseUrl: "", token: "admin-tok" }));
  URL.createObjectURL = jest.fn(() => "blob:mock");
  URL.revokeObjectURL = jest.fn();
  HTMLAnchorElement.prototype.click = jest.fn();
});

afterEach(() => {
  jest.restoreAllMocks();
});

function renderAuthed(ui: React.ReactElement) {
  return render(
    <SessionProvider>
      <RequireAdmin>{ui}</RequireAdmin>
    </SessionProvider>,
  );
}

describe("ADMIN-003 企业总览与组织治理界面", () => {
  it("渲染实例健康度与资源用量仪表盘", async () => {
    installAdminMock();
    renderAuthed(<OverviewPage />);
    await screen.findByText("实例总览与资源健康度");
    expect(await screen.findByText("加密备份存储")).toBeTruthy();
    expect(await screen.findByText(/个组织满足实例安全基线/)).toBeTruthy();
  });

  it("组织卡片展示 key_epoch、席位/集合/存储用量并可按类型筛选", async () => {
    installAdminMock();
    renderAuthed(<OrgsPage />);
    await screen.findByText("研发公司");
    expect(screen.getAllByText("3").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/key_epoch:/).length).toBeGreaterThan(0);
    expect(screen.getByText("家庭库")).toBeTruthy();

    fireEvent.change(screen.getByDisplayValue("全部类型"), { target: { value: "family" } });
    await waitFor(() => expect(screen.queryByText("研发公司")).toBeNull());
    expect(screen.getByText("家庭库")).toBeTruthy();
  });

  it("注销组织必须输入完整名称并通过 step-up 重认证", async () => {
    const calls = installAdminMock();
    renderAuthed(<OrgsPage />);
    await screen.findByText("研发公司");

    fireEvent.click(screen.getAllByRole("button", { name: "注销" })[0]);
    const dialog = await screen.findByRole("dialog");
    const confirmBtn = Array.from(dialog.querySelectorAll("button")).find(
      (b) => b.textContent === "注销并彻底清除",
    )!;
    expect(confirmBtn).toBeDisabled();

    const nameInput = dialog.querySelector("input[type=text]")!;
    fireEvent.change(nameInput, { target: { value: "研发" } });
    expect(confirmBtn).toBeDisabled();
    fireEvent.change(nameInput, { target: { value: "研发公司" } });
    expect(confirmBtn).toBeEnabled();

    fireEvent.click(confirmBtn);
    // Step-up modal appears; enter reauth credential.
    const reauthInput = await screen.findByPlaceholderText("输入凭据…");
    fireEvent.change(reauthInput, { target: { value: "admin-reauth-1" } });
    fireEvent.click(screen.getByRole("button", { name: "确认并执行" }));

    await waitFor(() => {
      const decomCalls = calls.filter((c) => c.url.includes("/decommission"));
      expect(decomCalls).toHaveLength(1);
      expect(decomCalls[0].headers["x-admin-reauth"]).toBe("admin-reauth-1");
      expect(JSON.parse(decomCalls[0].body ?? "{}")).toEqual({ confirm_name: "研发公司" });
    });
    expect(await screen.findByText(/已注销，租户数据与附件\/备份密文文件已清除/)).toBeTruthy();
  });
});

describe("ADMIN-004 用户与策略治理界面", () => {
  it("用户检索、冻结（带 step-up）与设备面板加载", async () => {
    const calls = installAdminMock();
    renderAuthed(<UsersPage />);
    await screen.findByText("alice@corp.example");

    fireEvent.change(screen.getByPlaceholderText("alice / example.com…"), {
      target: { value: "alice" },
    });
    fireEvent.change(screen.getByDisplayValue("全部状态"), { target: { value: "active" } });
    fireEvent.click(screen.getByRole("button", { name: "检索" }));

    await waitFor(() => {
      const userCalls = calls.filter((c) => c.url.includes("/api/v1/admin/users?"));
      expect(userCalls.some((c) => c.url.includes("username=alice") && c.url.includes("status=active"))).toBe(true);
    });

    fireEvent.click(screen.getByRole("button", { name: "冻结" }));
    const reauthInput = await screen.findByPlaceholderText("输入凭据…");
    fireEvent.change(reauthInput, { target: { value: "reauth-lock" } });
    fireEvent.click(screen.getByRole("button", { name: "确认并执行" }));
    await waitFor(() => {
      const lockCalls = calls.filter((c) => c.url.endsWith(`/users/${USER1.id}/lock`));
      expect(lockCalls).toHaveLength(1);
      expect(lockCalls[0].headers["x-admin-reauth"]).toBe("reauth-lock");
    });

    fireEvent.click(screen.getByRole("button", { name: "设备" }));
    expect(await screen.findByText("Alice's Laptop")).toBeTruthy();
  });

  it("登录台账支持异常过滤开关", async () => {
    const calls = installAdminMock();
    renderAuthed(<UsersPage />);
    await screen.findByText("alice@corp.example");
    fireEvent.click(screen.getByRole("button", { name: "设备与登录台账" }));
    await screen.findByText("近期登录事件（1）");
    fireEvent.click(screen.getByLabelText(/仅显示异常/));
    await waitFor(() => {
      expect(calls.some((c) => c.url.includes("anomalies_only=true"))).toBe(true);
    });
  });

  it("注册策略三模式切换、域名白名单与邀请码保密处理", async () => {
    const calls = installAdminMock();
    renderAuthed(<PoliciesPage />);
    // Wait for policies to load (radio cards only render once policies arrive).
    const domainRadio = await screen.findByLabelText(/域名白名单 \(domain_allowlist\)/);

    // Invite code is not rendered as plain text in an open field.
    const secretInputs = screen.queryAllByDisplayValue("invite-seed-xyz");
    expect(secretInputs).toHaveLength(0);

    // Switch to domain_allowlist and save domains via PUT with step-up.
    fireEvent.click(domainRadio);
    const textarea = await screen.findByLabelText(/允许的邮箱域名/);
    fireEvent.change(textarea, { target: { value: "corp.example.com, sub.example.org" } });
    fireEvent.click(screen.getByRole("button", { name: /保存域名白名单/ }));

    const reauthInput = await screen.findByPlaceholderText("输入凭据…");
    fireEvent.change(reauthInput, { target: { value: "policy-reauth" } });
    fireEvent.click(screen.getByRole("button", { name: "确认并执行" }));

    await waitFor(() => {
      const put = calls.find((c) => c.url.endsWith("/policies/registration_allowed_domains") && c.method === "PUT");
      expect(put).toBeDefined();
      expect(put!.headers["x-admin-reauth"]).toBe("policy-reauth");
      expect(JSON.parse(put!.body ?? "{}")).toEqual({
        value: ["corp.example.com", "sub.example.org"],
      });
    });
  });
});

describe("ADMIN-005 安全与合规中心界面", () => {
  it("审计检索、SIEM 导出触发与组织事件切换", async () => {
    const calls = installAdminMock();
    renderAuthed(<SecurityCenterPage />);
    await screen.findByText("admin.policies.update");

    fireEvent.click(screen.getByRole("button", { name: "SIEM (NDJSON)" }));
    await waitFor(() => {
      expect(calls.some((c) => c.url.includes("/audit/export?format=siem"))).toBe(true);
    });
    expect(await screen.findByText(/已导出 .*persona-audit-export.*|已导出 .*\.ndjson/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "组织事件 (org_events)" }));
    await screen.findByText("key_rotated");

    fireEvent.change(screen.getByDisplayValue("全部组织"), { target: { value: ORG1.id } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));
    await waitFor(() => {
      expect(calls.some((c) => c.url.includes(`/org-events?org_id=${ORG1.id}`))).toBe(true);
    });
  });

  it("展示 login_watch 异常告警与策略合规矩阵", async () => {
    installAdminMock();
    renderAuthed(<SecurityCenterPage />);
    await screen.findByText("审计日志浏览器");

    fireEvent.click(screen.getByRole("button", { name: "异常登录告警" }));
    await screen.findByText("ALERT 严重异常");
    expect(screen.getByText(/203\.0\.113\.9 · Unknown/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "策略合规矩阵" }));
    await screen.findByText("基线判定规则");
    expect(screen.getByText("100%")).toBeTruthy();
    expect(screen.getByText("25%")).toBeTruthy();
  });

  it("保留窗口与通知通道诊断如实展示 SMTP 未接入投递状态", async () => {
    installAdminMock();
    renderAuthed(<SecurityCenterPage />);
    await screen.findByText("审计日志浏览器");
    fireEvent.click(screen.getByRole("button", { name: "保留窗口与通知诊断" }));
    await screen.findByText("系统保留窗口");
    expect(screen.getByText("MT-RT-001 待实现")).toBeTruthy();
    expect(screen.getByText(/7 天/)).toBeTruthy();
  });
});
