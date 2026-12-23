import { AdminApiClient, ApiRequestError } from "../api/client";
import { installFetchMock } from "./testUtils";

afterEach(() => {
  jest.restoreAllMocks();
});

describe("AdminApiClient", () => {
  it("sends Bearer auth, omits cookies, and only attaches X-Admin-Reauth when provided", async () => {
    const calls = installFetchMock(() => ({ status: 200, body: { orgs: [] } }));
    const client = new AdminApiClient({
      baseUrl: "https://vault.example.com/",
      token: "admin-token-1",
    });

    await client.orgs();
    await client.setOrgStatus("org-1", "suspend", "step-up-token");

    expect(calls).toHaveLength(2);
    expect(calls[0].url).toBe("https://vault.example.com/api/v1/admin/orgs");
    expect(calls[0].method).toBe("GET");
    expect(calls[0].headers.authorization).toBe("Bearer admin-token-1");
    expect(calls[0].headers["x-admin-reauth"]).toBeUndefined();

    expect(calls[1].url).toBe("https://vault.example.com/api/v1/admin/orgs/org-1/suspend");
    expect(calls[1].headers["x-admin-reauth"]).toBe("step-up-token");
  });

  it("never attaches reauth to non-step-up calls such as overview or quota updates", async () => {
    const calls = installFetchMock(() => ({ status: 200, body: {} }));
    const client = new AdminApiClient({ baseUrl: "", token: "t" });
    await client.updateOrgQuota("o1", { seats_limit: 5 });
    await client.overview();
    expect(calls[0].headers["x-admin-reauth"]).toBeUndefined();
    expect(calls[0].body).toBe(JSON.stringify({ seats_limit: 5 }));
  });

  it("parses backend error envelope with items and status codes", async () => {
    installFetchMock(() => ({
      status: 422,
      body: {
        error: {
          code: "validation",
          message: "invalid policy value",
          items: [{ field: "registration_mode", issue: "must be open" }],
        },
      },
    }));
    const client = new AdminApiClient({ baseUrl: "", token: "t" });
    await expect(client.policies()).rejects.toMatchObject({
      status: 422,
      code: "validation",
      message: "invalid policy value",
      items: [{ field: "registration_mode", issue: "must be open" }],
    });

    installFetchMock(() => ({
      status: 401,
      body: { error: { code: "unauthorized", message: "bad token" } },
    }));
    await expect(client.overview()).rejects.toBeInstanceOf(ApiRequestError);
  });

  it("handles non-JSON error bodies safely", async () => {
    installFetchMock(() => ({ status: 502, rawBody: "Bad Gateway upstream text" }));
    const client = new AdminApiClient({ baseUrl: "", token: "t" });
    await expect(client.diagnostics()).rejects.toThrow(/502/);
  });

  it("encodes query parameters and skips empty or undefined filters", async () => {
    const calls = installFetchMock(() => ({ status: 200, body: { users: [] } }));
    const client = new AdminApiClient({ baseUrl: "", token: "t" });
    await client.users({ username: "a b@example.com", status: undefined });
    expect(calls[0].url).toBe("/api/v1/admin/users?username=a+b%40example.com");
  });

  it("downloads text exports and derives filename from Content-Disposition", async () => {
    installFetchMock((url) => {
      if (url.includes("siem")) {
        return {
          status: 200,
          contentType: "application/x-ndjson; charset=utf-8",
          rawBody: '{"event":{"action":"x"}}\n',
          headers: { "content-disposition": 'attachment; filename="custom.ndjson"' },
        };
      }
      return {
        status: 200,
        contentType: "text/csv; charset=utf-8",
        rawBody: "id,action\n1,\"x\"\n",
      };
    });
    const client = new AdminApiClient({ baseUrl: "", token: "t" });
    const csv = await client.auditExport({ format: "csv" });
    expect(csv.text).toBe("id,action\n1,\"x\"\n");
    expect(csv.filename).toBe("persona-audit-export.csv");

    const siem = await client.auditExport({ format: "siem" });
    expect(siem.filename).toBe("custom.ndjson");
    expect(siem.text).toContain('"action":"x"');
  });

  it("sends invite code only in request body, never query string", async () => {
    const calls = installFetchMock(() => ({
      status: 200,
      body: { registration_mode: "invite_only", registration_allowed_domains: [], registration_invite_code: "abc" },
    }));
    const client = new AdminApiClient({ baseUrl: "", token: "t" });
    await client.updatePolicy("registration_invite_code", "abc", "reauth");
    expect(calls[0].url).not.toContain("abc");
    expect(JSON.parse(calls[0].body ?? "{}")).toEqual({ value: "abc" });
  });
});
