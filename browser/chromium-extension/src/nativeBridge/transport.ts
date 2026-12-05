import type { NativeBridgeResponse, StatusPayload } from './types.js';

const DEFAULT_NATIVE_HOST = 'com.persona.native';

// ---- transport layer platform adaptation (same file for chromium and Safari, M5 batch 5a) ----
// chromium: NMH stdio bridge (com.persona.native, a fresh process per request).
// Safari: browser.runtime.sendNativeMessage hands the same JSON message to the host app's
// SafariWebExtensionHandler (the host process launches `persona bridge` on its behalf) —
// the message format is fully isomorphic with the bridge protocol; only the host name
// (app bundle id) and the global object (browser over chrome) diverge, the protocol layer is unchanged.
let nativeHostOverride: string | null = null;

/** The Safari host bundle id differs from the chromium NMH name; the extension entry point injects it per platform,
 * passing null restores the chromium default. */
export function setNativeHost(host: string | null): void {
    nativeHostOverride = host;
}

export function defaultNativeHost(): string {
    return nativeHostOverride ?? DEFAULT_NATIVE_HOST;
}

interface NativeMessagingRuntime {
    runtime: {
        sendNativeMessage: (
            host: string,
            message: Record<string, any>,
            callback: (response: any) => void
        ) => void;
        lastError?: { message: string } | undefined;
    };
}

/** Prefer browser.* (Safari / standard WebExtension), fall back to chrome.* (chromium). */
function extensionRuntime(): NativeMessagingRuntime {
    const g = globalThis as any;
    const candidate = g.browser?.runtime?.sendNativeMessage ? g.browser : g.chrome;
    if (!candidate?.runtime?.sendNativeMessage) {
        throw new Error('native_messaging_unavailable');
    }
    return candidate as NativeMessagingRuntime;
}

export function generateRequestId(): string {
    return crypto.randomUUID?.() ?? String(Date.now());
}

export async function sendNativeMessage<T = any>(
    message: Record<string, any>,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<T>> {
    return new Promise((resolve) => {
        let runtime: NativeMessagingRuntime;
        try {
            runtime = extensionRuntime();
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            resolve({ ok: false, error: msg });
            return;
        }
        try {
            runtime.runtime.sendNativeMessage(host, message, (response) => {
                const err = runtime.runtime.lastError;
                if (err) {
                    resolve({
                        ok: false,
                        error: err.message
                    });
                    return;
                }
                resolve((response ?? {}) as NativeBridgeResponse<T>);
            });
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            resolve({ ok: false, error: msg });
        }
    });
}

/**
 * Get vault status (locked/unlocked, active identity).
 */
export async function getStatus(host = defaultNativeHost()): Promise<NativeBridgeResponse<StatusPayload>> {
    return sendNativeMessage<StatusPayload>({
        type: 'status',
        request_id: generateRequestId(),
        payload: {}
    }, host);
}
