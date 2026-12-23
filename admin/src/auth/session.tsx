import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { ReactNode } from "react";
import { AdminApiClient, ApiRequestError } from "../api/client";
import { ReauthDialog } from "../components/ReauthDialog";

const STORAGE_KEY = "persona.admin.session.v1";

interface StoredSession {
  baseUrl: string;
  token: string;
}

export interface SessionContextValue {
  client: AdminApiClient | null;
  baseUrl: string;
  verifying: boolean;
  notice: string | null;
  connect: (baseUrl: string, token: string) => Promise<void>;
  logout: (notice?: string) => void;
  /** Opens the step-up modal and resolves with the re-presented credential. */
  requestStepUp: () => Promise<string>;
  /** Normalizes an API failure to a banner message; signs out on 401. */
  handleError: (err: unknown) => string;
}

const SessionContext = createContext<SessionContextValue | null>(null);

function readStoredSession(): StoredSession | null {
  try {
    const raw = window.sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredSession;
    if (typeof parsed.token === "string" && parsed.token && typeof parsed.baseUrl === "string") {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function writeStoredSession(value: StoredSession | null): void {
  try {
    if (value) {
      window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(value));
    } else {
      window.sessionStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Private-browsing / quota errors must never break in-memory admin auth.
  }
}

export function formatErrorMessage(err: unknown): string {
  if (err instanceof ApiRequestError) {
    const itemText = err.items.length
      ? `（${err.items.map((i) => `${i.field}: ${i.issue}`).join("；")}）`
      : "";
    return `${err.message}${itemText}`;
  }
  if (err instanceof Error) {
    if (err.name === "TypeError" && /fetch|network|Failed/i.test(err.message)) {
      return `无法连接服务端：请检查实例地址、HTTPS/CORS 与网络可达性（${err.message}）`;
    }
    return err.message;
  }
  return String(err ?? "未知错误");
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [stored] = useState<StoredSession | null>(() => readStoredSession());
  const [client, setClient] = useState<AdminApiClient | null>(null);
  const [baseUrl, setBaseUrl] = useState<string>(stored?.baseUrl ?? "");
  const [verifying, setVerifying] = useState<boolean>(() => stored !== null);
  const [notice, setNotice] = useState<string | null>(null);
  const [stepUpPending, setStepUpPending] = useState(false);
  const stepUpResolveRef = useRef<((value: string) => void) | null>(null);
  const stepUpRejectRef = useRef<((reason: Error) => void) | null>(null);

  const logout = useCallback((nextNotice?: string) => {
    writeStoredSession(null);
    setClient(null);
    setNotice(nextNotice ?? null);
  }, []);

  // Restore session from sessionStorage and verify it is still authorized.
  useEffect(() => {
    if (!stored) return;
    const restoredClient = new AdminApiClient({ baseUrl: stored.baseUrl, token: stored.token });
    let cancelled = false;
    restoredClient
      .overview()
      .then(() => {
        if (!cancelled) {
          setClient(restoredClient);
          setBaseUrl(stored.baseUrl);
          setVerifying(false);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setVerifying(false);
          logout(formatErrorMessage(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [stored, logout]);

  const connect = useCallback(async (rawBaseUrl: string, rawToken: string) => {
    const token = rawToken.trim();
    const normalizedBase = rawBaseUrl.trim().replace(/\/+$/, "");
    if (!token) {
      throw new Error("请输入管理员令牌或 Super-Admin 会话令牌");
    }
    setNotice(null);
    const nextClient = new AdminApiClient({ baseUrl: normalizedBase, token });
    await nextClient.overview();
    writeStoredSession({ baseUrl: normalizedBase, token });
    setBaseUrl(normalizedBase);
    setClient(nextClient);
  }, []);

  const requestStepUp = useCallback(() => {
    setStepUpPending(true);
    return new Promise<string>((resolve, reject) => {
      stepUpResolveRef.current = resolve;
      stepUpRejectRef.current = reject;
    });
  }, []);

  const settleStepUp = useCallback((credential: string | null) => {
    const resolve = stepUpResolveRef.current;
    const reject = stepUpRejectRef.current;
    stepUpResolveRef.current = null;
    stepUpRejectRef.current = null;
    setStepUpPending(false);
    if (credential !== null) {
      resolve?.(credential);
    } else {
      reject?.(new Error("已取消重认证，操作未执行"));
    }
  }, []);

  const handleError = useCallback(
    (err: unknown): string => {
      if (err instanceof ApiRequestError && err.status === 401) {
        logout("认证已失效或权限被撤销，请重新登录。");
      }
      return formatErrorMessage(err);
    },
    [logout],
  );

  const value = useMemo<SessionContextValue>(
    () => ({
      client,
      baseUrl,
      verifying,
      notice,
      connect,
      logout,
      requestStepUp,
      handleError,
    }),
    [client, baseUrl, verifying, notice, connect, logout, requestStepUp, handleError],
  );

  return (
    <SessionContext.Provider value={value}>
      {children}
      {stepUpPending && (
        <ReauthDialog
          onSubmit={(cred) => settleStepUp(cred)}
          onCancel={() => settleStepUp(null)}
        />
      )}
    </SessionContext.Provider>
  );
}

export function useSession(): SessionContextValue {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error("useSession must be used inside <SessionProvider>");
  return ctx;
}
