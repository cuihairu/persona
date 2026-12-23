export interface MockReply {
  status?: number;
  body?: unknown;
  rawBody?: string;
  contentType?: string;
  headers?: Record<string, string>;
}

export interface RecordedCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
}

/**
 * Installs a deterministic global.fetch mock (structural Response shape —
 * avoids relying on `Response` inside jsdom's sandbox globals).
 */
export function installFetchMock(
  handler: (url: string, method: string, headers: Record<string, string>, body: string | undefined) => MockReply | undefined,
): RecordedCall[] {
  const calls: RecordedCall[] = [];
  const mockFn = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = {};
    if (init?.headers) {
      for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
        headers[k.toLowerCase()] = v;
      }
    }
    const body = typeof init?.body === "string" ? init.body : undefined;
    calls.push({ url, method, headers, body });

    const reply = handler(url, method, headers, body) ?? {
      status: 404,
      body: { error: { code: "absent", message: `unmocked ${method} ${url}` } },
    };
    const status = reply.status ?? 200;
    const text =
      reply.rawBody !== undefined
        ? reply.rawBody
        : reply.body !== undefined
          ? JSON.stringify(reply.body)
          : "";
    const ct =
      reply.contentType ??
      (reply.rawBody !== undefined ? "text/plain; charset=utf-8" : "application/json");
    const headerMap: Record<string, string> = {
      "content-type": ct,
      ...Object.fromEntries(Object.entries(reply.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])),
    };
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (name: string) => headerMap[name.toLowerCase()] ?? null },
      text: async () => text,
      json: async () => JSON.parse(text),
    } as unknown as Response;
  });
  globalThis.fetch = mockFn as unknown as typeof fetch;
  return calls;
}
