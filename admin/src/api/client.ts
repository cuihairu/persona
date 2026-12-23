import type {
  AdminOrg,
  AdminPolicySet,
  AdminUser,
  AuditEvent,
  ComplianceMatrix,
  Diagnostics,
  ExportFormat,
  LoginWatchData,
  OrgEvent,
  Overview,
  SuperAdminsResponse,
  UserDevice,
} from "../types";

export interface ErrorItem {
  field: string;
  issue: string;
}

export class ApiRequestError extends Error {
  readonly status: number;
  readonly code: string;
  readonly items: ErrorItem[];

  constructor(status: number, code: string, message: string, items: ErrorItem[] = []) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
    this.code = code;
    this.items = items;
  }
}

export interface DownloadPayload {
  text: string;
  contentType: string;
  filename: string;
}

export interface AdminApiClientOptions {
  /** Server origin, e.g. `https://vault.example.com` ("" = same origin). */
  baseUrl: string;
  /** Bearer credential: PERSONA_ADMIN_TOKEN or Super-Admin session/OIDC token. */
  token: string;
  fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  /** Step-up credential for high-risk operations (sent as X-Admin-Reauth). */
  reauthToken?: string;
}

function normalizeBaseUrl(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

function buildQuery(query?: Record<string, string | number | boolean | undefined>): string {
  if (!query) return "";
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === "") continue;
    params.set(key, String(value));
  }
  const s = params.toString();
  return s ? `?${s}` : "";
}

/**
 * Unified typed API client for `/api/v1/admin/*`.
 *
 * Security properties:
 * - Bearer header auth only, `credentials: "omit"` -> no ambient cookies, CSRF-safe.
 * - `X-Admin-Reauth` is attached only when a call explicitly passes `reauthToken`.
 * - `Referrer-Policy: no-referrer` and `cache: "no-store"` so admin URLs/data
 *   never leak via Referer or shared caches.
 */
export class AdminApiClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: AdminApiClientOptions) {
    this.baseUrl = normalizeBaseUrl(opts.baseUrl);
    this.token = opts.token;
    this.fetchImpl =
      opts.fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => globalThis.fetch(input, init));
  }

  async request<T>(
    method: string,
    path: string,
    opts: RequestOptions = {},
  ): Promise<{ data: T; contentType: string; disposition: string | null }> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      Authorization: `Bearer ${this.token}`,
    };
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (opts.reauthToken !== undefined && opts.reauthToken !== "") {
      headers["X-Admin-Reauth"] = opts.reauthToken;
    }

    const resp = await this.fetchImpl(
      `${this.baseUrl}/api/v1/admin${path}${buildQuery(opts.query)}`,
      {
        method,
        headers,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
      },
    );

    const contentType = resp.headers.get("content-type") ?? "";
    if (!resp.ok) {
      const text = await resp.text();
      let code = "http_error";
      let message = `请求失败 (HTTP ${resp.status})`;
      let items: ErrorItem[] = [];
      try {
        const parsed = JSON.parse(text) as {
          error?: { code?: string; message?: string; items?: ErrorItem[] };
        };
        if (parsed.error) {
          code = parsed.error.code ?? code;
          message = parsed.error.message ?? message;
          items = parsed.error.items ?? [];
        }
      } catch {
        if (text) message = `${message}: ${text.slice(0, 200)}`;
      }
      if (resp.status === 401) {
        message = `认证失败 (401)：${message}`;
      } else if (resp.status === 403 && opts.reauthToken === undefined) {
        message = `权限不足或需要重认证 (403)：${message}`;
      }
      throw new ApiRequestError(resp.status, code, message, items);
    }

    if (resp.status === 204) {
      return { data: undefined as T, contentType, disposition: null };
    }
    const disposition = resp.headers.get("content-disposition");
    const text = await resp.text();
    if (!text) {
      return { data: undefined as T, contentType, disposition };
    }
    if (contentType.includes("application/json")) {
      return { data: JSON.parse(text) as T, contentType, disposition };
    }
    return { data: text as unknown as T, contentType, disposition };
  }

  private async getJson<T>(
    path: string,
    query?: Record<string, string | number | boolean | undefined>,
  ): Promise<T> {
    const res = await this.request<T>("GET", path, { query });
    return res.data;
  }

  private async download(
    path: string,
    query: Record<string, string | number | boolean | undefined>,
    fallbackStem: string,
  ): Promise<DownloadPayload> {
    const res = await this.request<string>("GET", path, { query });
    const ext = res.contentType.includes("ndjson")
      ? "ndjson"
      : res.contentType.includes("json")
        ? "json"
        : "csv";
    return {
      text: res.data,
      contentType: res.contentType,
      filename: res.disposition?.match(/filename="([^"]+)"/)?.[1] ?? `${fallbackStem}.${ext}`,
    };
  }

  // Overview & diagnostics
  overview(): Promise<Overview> {
    return this.getJson<Overview>("/overview");
  }

  diagnostics(): Promise<Diagnostics> {
    return this.getJson<Diagnostics>("/diagnostics");
  }

  // Organization governance
  orgs(): Promise<{ orgs: AdminOrg[] }> {
    return this.getJson("/orgs");
  }

  async updateOrgQuota(
    orgId: string,
    patch: { seats_limit?: number; collections_limit?: number; storage_quota_bytes?: number },
  ): Promise<void> {
    await this.request("PATCH", `/orgs/${encodeURIComponent(orgId)}/quota`, { body: patch });
  }

  async setOrgStatus(
    orgId: string,
    action: "suspend" | "unsuspend",
    reauthToken: string,
  ): Promise<void> {
    await this.request(
      "POST",
      `/orgs/${encodeURIComponent(orgId)}/${encodeURIComponent(action)}`,
      { body: {}, reauthToken },
    );
  }

  decommissionOrg(
    orgId: string,
    confirmName: string,
    reauthToken: string,
  ): Promise<{ decommissioned: string }> {
    return this.request<{ decommissioned: string }>(
      "POST",
      `/orgs/${encodeURIComponent(orgId)}/decommission`,
      { body: { confirm_name: confirmName }, reauthToken },
    ).then((r) => r.data);
  }

  // User governance
  users(query: { username?: string; status?: string }): Promise<{ users: AdminUser[] }> {
    return this.getJson("/users", query);
  }

  async setUserStatus(
    accountId: string,
    action: "lock" | "unlock",
    reauthToken: string,
  ): Promise<void> {
    await this.request(
      "POST",
      `/users/${encodeURIComponent(accountId)}/${encodeURIComponent(action)}`,
      { body: {}, reauthToken },
    );
  }

  revokeUserSessions(
    accountId: string,
    reauthToken: string,
  ): Promise<{ revoked: number }> {
    return this.request<{ revoked: number }>(
      "DELETE",
      `/users/${encodeURIComponent(accountId)}/sessions`,
      { reauthToken },
    ).then((r) => r.data);
  }

  userDevices(accountId: string): Promise<{ devices: UserDevice[] }> {
    return this.getJson(`/users/${encodeURIComponent(accountId)}/devices`);
  }

  async revokeUserDevice(
    accountId: string,
    deviceId: string,
    reauthToken: string,
  ): Promise<void> {
    await this.request(
      "POST",
      `/users/${encodeURIComponent(accountId)}/devices/${encodeURIComponent(deviceId)}/revoke`,
      { body: {}, reauthToken },
    );
  }

  // Policies & Super-Admins
  policies(): Promise<AdminPolicySet> {
    return this.getJson("/policies");
  }

  updatePolicy(
    policyKey: string,
    value: unknown,
    reauthToken: string,
  ): Promise<AdminPolicySet> {
    return this.request<AdminPolicySet>(
      "PUT",
      `/policies/${encodeURIComponent(policyKey)}`,
      { body: { value }, reauthToken },
    ).then((r) => r.data);
  }

  superAdmins(): Promise<SuperAdminsResponse> {
    return this.getJson("/super-admins");
  }

  async grantSuperAdmin(accountId: string, reauthToken: string): Promise<void> {
    await this.request("PUT", `/super-admins/${encodeURIComponent(accountId)}`, {
      body: {},
      reauthToken,
    });
  }

  async revokeSuperAdmin(accountId: string, reauthToken: string): Promise<void> {
    await this.request("DELETE", `/super-admins/${encodeURIComponent(accountId)}`, {
      reauthToken,
    });
  }

  // Login ledger
  loginWatch(query: { anomaliesOnly?: boolean; limit?: number }): Promise<LoginWatchData> {
    return this.getJson("/login-watch", {
      anomalies_only: query.anomaliesOnly ? "true" : undefined,
      limit: query.limit,
    });
  }

  // Audit & org events
  audit(query: {
    action?: string;
    user_id?: string;
    resource_type?: string;
    cursor?: string;
  }): Promise<{ events: AuditEvent[]; next_cursor: string | null }> {
    return this.getJson("/audit", query);
  }

  auditExport(query: {
    action?: string;
    user_id?: string;
    resource_type?: string;
    format: ExportFormat;
  }): Promise<DownloadPayload> {
    return this.download("/audit/export", { ...query }, "persona-audit-export");
  }

  orgEvents(query: {
    org_id?: string;
    event_type?: string;
    actor_account_id?: string;
    cursor?: string;
  }): Promise<{ events: OrgEvent[]; next_cursor: string | null }> {
    return this.getJson("/org-events", query);
  }

  orgEventsExport(query: {
    org_id?: string;
    event_type?: string;
    format: ExportFormat;
  }): Promise<DownloadPayload> {
    return this.download("/org-events/export", { ...query }, "persona-org-events-export");
  }

  complianceMatrix(): Promise<ComplianceMatrix> {
    return this.getJson("/compliance/matrix");
  }
}
