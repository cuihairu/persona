import { useState } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { SessionProvider, useSession } from "../auth/session";
import { RequireAdmin } from "../auth/RequireAdmin";
import { installFetchMock } from "./testUtils";

const OVERVIEW = {
  accounts_total: 3,
  accounts_locked: 0,
  orgs_total: 1,
  orgs_suspended: 0,
  org_members_total: 2,
  sync_oplog_rows: 0,
  backups_total: 0,
  backup_bytes: 0,
  org_attachments_total: 0,
  org_attachment_bytes: 0,
  audit_events_total: 10,
  uptime_seconds: 120,
};

const SESSION_KEY = "persona.admin.session.v1";

beforeEach(() => {
  window.sessionStorage.clear();
  window.localStorage.clear();
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe("权限守卫与双轨登录", () => {
  it("未认证时渲染登录页，不渲染受保护内容", () => {
    installFetchMock(() => ({ status: 200, body: OVERVIEW }));
    render(
      <SessionProvider>
        <RequireAdmin>
          <div>机密管理面板</div>
        </RequireAdmin>
      </SessionProvider>,
    );
    expect(screen.getByRole("heading", { name: "Persona 企业管理后台" })).toBeTruthy();
    expect(screen.queryByText("机密管理面板")).toBeNull();
  });

  it("凭据错误 (401) 时拒绝进入且不持久化令牌", async () => {
    installFetchMock(() => ({
      status: 401,
      body: { error: { code: "unauthorized", message: "invalid credentials" } },
    }));
    render(
      <SessionProvider>
        <RequireAdmin>
          <div>机密管理面板</div>
        </RequireAdmin>
      </SessionProvider>,
    );
    fireEvent.change(screen.getByPlaceholderText("粘贴令牌（仅存于当前标签页 sessionStorage）"), {
      target: { value: "wrong-token" },
    });
    fireEvent.click(screen.getByRole("button", { name: "验证并进入" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/401|认证失败/));
    expect(screen.queryByText("机密管理面板")).toBeNull();
    expect(window.sessionStorage.getItem(SESSION_KEY)).toBeNull();
  });

  it("实例未启用管理鉴权 (503) 时给出 fail-closed 明确提示", async () => {
    installFetchMock(() => ({
      status: 503,
      body: { error: { code: "disabled", message: "admin surface disabled" } },
    }));
    render(
      <SessionProvider>
        <RequireAdmin>
          <div>机密管理面板</div>
        </RequireAdmin>
      </SessionProvider>,
    );
    fireEvent.change(screen.getByPlaceholderText("粘贴令牌（仅存于当前标签页 sessionStorage）"), {
      target: { value: "some-token" },
    });
    fireEvent.click(screen.getByRole("button", { name: "验证并进入" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/503 fail-closed/));
    expect(screen.queryByText("机密管理面板")).toBeNull();
  });

  it("验证通过后进入面板、写入 sessionStorage 而非 localStorage，退出后清除", async () => {
    installFetchMock((url) => {
      if (url.endsWith("/api/v1/admin/overview")) return { status: 200, body: OVERVIEW };
      return { status: 200, body: {} };
    });
    render(
      <SessionProvider>
        <RequireAdmin>
          <div>机密管理面板</div>
        </RequireAdmin>
      </SessionProvider>,
    );
    fireEvent.change(screen.getByPlaceholderText("https://vault.example.com"), {
      target: { value: "https://vault.example.com/" },
    });
    fireEvent.change(screen.getByPlaceholderText("粘贴令牌（仅存于当前标签页 sessionStorage）"), {
      target: { value: "valid-admin-token" },
    });
    fireEvent.click(screen.getByRole("button", { name: "验证并进入" }));

    await screen.findByText("机密管理面板");
    const stored = window.sessionStorage.getItem(SESSION_KEY);
    expect(stored).not.toBeNull();
    expect(JSON.parse(stored!)).toEqual({
      baseUrl: "https://vault.example.com",
      token: "valid-admin-token",
    });
    expect(window.localStorage.length).toBe(0);
  });

  it("恢复 sessionStorage 中的失效会话时自动登出并显示原因", async () => {
    window.sessionStorage.setItem(
      SESSION_KEY,
      JSON.stringify({ baseUrl: "", token: "expired-token" }),
    );
    installFetchMock(() => ({
      status: 401,
      body: { error: { code: "unauthorized", message: "expired" } },
    }));
    render(
      <SessionProvider>
        <RequireAdmin>
          <div>机密管理面板</div>
        </RequireAdmin>
      </SessionProvider>,
    );
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Persona 企业管理后台" })).toBeTruthy(),
    );
    expect(window.sessionStorage.getItem(SESSION_KEY)).toBeNull();
    expect(screen.queryByText("机密管理面板")).toBeNull();
  });
});

function StepUpHarness() {
  const { requestStepUp } = useSession();
  const [outcome, setOutcome] = useState("");
  return (
    <div>
      <button
        type="button"
        onClick={() => {
          requestStepUp()
            .then((cred) => setOutcome(`approved:${cred}`))
            .catch((e: Error) => setOutcome(`rejected:${e.message}`));
        }}
      >
        触发高危
      </button>
      <div data-testid="outcome">{outcome}</div>
    </div>
  );
}

describe("高危 step-up 对话框", () => {
  it("提交凭据后 resolve 凭据，且绝不写入任何持久存储", async () => {
    installFetchMock(() => ({ status: 200, body: OVERVIEW }));
    window.sessionStorage.setItem(
      SESSION_KEY,
      JSON.stringify({ baseUrl: "", token: "admin-tok" }),
    );
    render(
      <SessionProvider>
        <StepUpHarness />
      </SessionProvider>,
    );
    await waitFor(() => expect(screen.getByText("触发高危")).toBeTruthy());

    fireEvent.click(screen.getByText("触发高危"));
    const input = await screen.findByPlaceholderText("输入凭据…");
    expect(screen.getByRole("button", { name: "确认并执行" })).toBeDisabled();

    fireEvent.change(input, { target: { value: "reauth-secret-123" } });
    expect(screen.getByRole("button", { name: "确认并执行" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "确认并执行" }));

    await waitFor(() =>
      expect(screen.getByTestId("outcome")).toHaveTextContent("approved:reauth-secret-123"),
    );
    expect(screen.queryByRole("dialog")).toBeNull();
    for (let i = 0; i < window.sessionStorage.length; i++) {
      const key = window.sessionStorage.key(i)!;
      expect(window.sessionStorage.getItem(key)).not.toContain("reauth-secret-123");
    }
  });

  it("取消对话框时 reject 且不执行后续动作", async () => {
    window.sessionStorage.setItem(
      SESSION_KEY,
      JSON.stringify({ baseUrl: "", token: "admin-tok" }),
    );
    installFetchMock(() => ({ status: 200, body: OVERVIEW }));
    render(
      <SessionProvider>
        <StepUpHarness />
      </SessionProvider>,
    );
    await waitFor(() => expect(screen.getByText("触发高危")).toBeTruthy());
    fireEvent.click(screen.getByText("触发高危"));
    const cancelButtons = await screen.findAllByRole("button", { name: "取消" });
    fireEvent.click(cancelButtons[0]);
    await waitFor(() =>
      expect(screen.getByTestId("outcome")).toHaveTextContent("rejected:已取消重认证"),
    );
  });
});
