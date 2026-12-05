import { defaultNativeHost, sendNativeMessage, generateRequestId } from './transport.js';
import type { NativeBridgeResponse, HelloResponsePayload } from './types.js';

const PAIRING_STORAGE_KEY = 'persona_native_pairing_v1';

interface PairingState {
    clientInstanceId: string;
    pairingKeyB64?: string;
    sessionId?: string;
    sessionExpiresAtMs?: number;
    lastPairingCode?: string;
    lastPairingExpiresAtMs?: number;
}

/** Global WebExtension namespace: browser (Safari / standard) first, chrome (chromium) as fallback. */
function extensionGlobal(): { runtime: any; storage?: any } {
    const g = globalThis as any;
    return g.browser ?? g.chrome;
}

/**
 * Pairing state (including the long-lived HMAC pairing key) may only go into `chrome.storage.session`
 * (memory area, wiped when the browser exits). Never persist to `storage.local` (unencrypted disk area);
 * if the session area is unavailable (older environments), prefer demanding a re-pair over touching disk.
 */
function sessionArea(): any {
    return extensionGlobal().storage?.session;
}

function storageGet<T>(key: string): Promise<T | undefined> {
    return new Promise((resolve) => {
        const area = sessionArea();
        if (!area) return resolve(undefined);
        area.get(key, (value: any) => resolve(value?.[key] as T | undefined));
    });
}

function storageSet<T>(key: string, value: T): Promise<void> {
    return new Promise((resolve) => {
        const area = sessionArea();
        if (!area) return resolve();
        area.set({ [key]: value }, () => resolve());
    });
}

/** Older versions wrote pairing state to the persistent area; read once during migration to move it into the memory area. */
function storageLocalGet<T>(key: string): Promise<T | undefined> {
    return new Promise((resolve) => {
        const local = extensionGlobal().storage?.local;
        if (!local) return resolve(undefined);
        local.get(key, (value: any) => resolve(value?.[key] as T | undefined));
    });
}

/** Scrub the persistent area after migration (erase the pairing key that already landed on disk). */
function storageLocalRemove(key: string): Promise<void> {
    return new Promise((resolve) => {
        const local = extensionGlobal().storage?.local;
        if (!local) return resolve();
        local.remove(key, () => resolve());
    });
}

async function loadPairingState(): Promise<PairingState> {
    const existing = await storageGet<PairingState>(PAIRING_STORAGE_KEY);
    if (existing?.clientInstanceId) return existing;
    // One-time migration: legacy versions persisted the pairing state to
    // storage.local; move it into the session area and scrub the disk copy.
    const legacy = await storageLocalGet<PairingState>(PAIRING_STORAGE_KEY);
    if (legacy?.clientInstanceId) {
        await storageSet(PAIRING_STORAGE_KEY, legacy);
        await storageLocalRemove(PAIRING_STORAGE_KEY);
        return legacy;
    }
    const clientInstanceId = crypto.randomUUID?.() ?? String(Date.now());
    const state: PairingState = { clientInstanceId };
    await storageSet(PAIRING_STORAGE_KEY, state);
    return state;
}

async function savePairingState(patch: Partial<PairingState>): Promise<PairingState> {
    const existing = await loadPairingState();
    const next: any = { ...existing, ...patch };
    for (const key of Object.keys(next)) {
        if (next[key] === undefined) delete next[key];
    }
    await storageSet(PAIRING_STORAGE_KEY, next);
    return next as PairingState;
}

export async function getPairingState(): Promise<PairingState> {
    return loadPairingState();
}

function canonicalizeJson(value: any): any {
    if (Array.isArray(value)) return value.map(canonicalizeJson);
    if (value && typeof value === 'object') {
        const out: any = {};
        for (const key of Object.keys(value).sort()) {
            out[key] = canonicalizeJson(value[key]);
        }
        return out;
    }
    return value;
}

function base64UrlEncode(bytes: Uint8Array): string {
    let binary = '';
    for (const b of bytes) binary += String.fromCharCode(b);
    const b64 = btoa(binary);
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecodeToBytes(b64url: string): Uint8Array {
    const padded = b64url.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(b64url.length / 4) * 4, '=');
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

async function hmacSha256Base64Url(keyBytes: Uint8Array, message: string): Promise<string> {
    const key = await crypto.subtle.importKey(
        'raw',
        keyBytes as unknown as BufferSource,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );
    const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
    return base64UrlEncode(new Uint8Array(sig));
}

async function buildAuth(
    kind: string,
    requestId: string,
    payload: any,
    sessionId: string,
    pairingKeyB64: string
): Promise<{ session_id: string; ts_ms: number; nonce: string; signature: string }> {
    const tsMs = Date.now();
    const nonce = crypto.randomUUID?.() ?? String(tsMs);
    const payloadJson = JSON.stringify(canonicalizeJson(payload ?? {}));
    const signingInput = `${kind}\n${requestId}\n${payloadJson}\n${sessionId}\n${tsMs}\n${nonce}`;
    const keyBytes = base64UrlDecodeToBytes(pairingKeyB64);
    const signature = await hmacSha256Base64Url(keyBytes, signingInput);
    return { session_id: sessionId, ts_ms: tsMs, nonce, signature };
}

/**
 * Send hello handshake to the native bridge.
 */
export async function hello(host = defaultNativeHost()): Promise<NativeBridgeResponse<HelloResponsePayload>> {
    const state = await loadPairingState();
    const response = await sendNativeMessage<HelloResponsePayload>({
        type: 'hello',
        request_id: generateRequestId(),
        payload: {
            extension_id: extensionGlobal().runtime.id,
            extension_version: extensionGlobal().runtime.getManifest().version,
            protocol_version: 11,
            client_instance_id: state.clientInstanceId
        }
    }, host);

    if (response?.ok && (response as any)?.payload?.session_id) {
        const payload = (response as any).payload as HelloResponsePayload;
        await savePairingState({
            sessionId: payload.session_id ?? undefined,
            sessionExpiresAtMs: payload.session_expires_at_ms ?? undefined
        });
    }

    return response;
}

export async function requestPairingCode(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<{ code: string; expires_at_ms: number; approval_command: string }>> {
    const state = await loadPairingState();
    const response = await sendNativeMessage({
        type: 'pairing_request',
        request_id: generateRequestId(),
        payload: {
            extension_id: chrome.runtime.id,
            client_instance_id: state.clientInstanceId
        }
    }, host);

    if (response?.ok && (response as any)?.payload?.code) {
        const payload = (response as any).payload as any;
        await savePairingState({
            lastPairingCode: payload.code,
            lastPairingExpiresAtMs: payload.expires_at_ms
        });
    }

    return response as any;
}

export async function finalizePairing(
    code: string,
    host = defaultNativeHost()
): Promise<
    NativeBridgeResponse<{
        paired: boolean;
        pairing_key_b64: string;
        session_id: string;
        session_expires_at_ms: number;
    }>
> {
    const state = await loadPairingState();
    const response = await sendNativeMessage({
        type: 'pairing_finalize',
        request_id: generateRequestId(),
        payload: {
            extension_id: chrome.runtime.id,
            client_instance_id: state.clientInstanceId,
            code
        }
    }, host);

    if (response?.ok && (response as any)?.payload?.pairing_key_b64) {
        const payload = (response as any).payload as any;
        await savePairingState({
            pairingKeyB64: payload.pairing_key_b64,
            sessionId: payload.session_id,
            sessionExpiresAtMs: payload.session_expires_at_ms,
            lastPairingCode: undefined,
            lastPairingExpiresAtMs: undefined
        });
    }

    return response as any;
}

async function ensureSession(host = defaultNativeHost()): Promise<PairingState> {
    const state = await loadPairingState();
    if (!state.pairingKeyB64) {
        return state;
    }

    const now = Date.now();
    const expiresAt = state.sessionExpiresAtMs ?? 0;
    const hasValid = Boolean(state.sessionId) && expiresAt > now + 60_000; // refresh 1min early
    if (hasValid) return state;

    await hello(host);
    return loadPairingState();
}

export async function sendAuthedNativeMessage<T = any>(
    kind: string,
    payload: any,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<T>> {
    const requestId = generateRequestId();
    const state = await ensureSession(host);

    if (!state.pairingKeyB64 || !state.sessionId) {
        return { ok: false, error: 'pairing_required' };
    }

    const auth = await buildAuth(kind, requestId, payload, state.sessionId, state.pairingKeyB64);
    return sendNativeMessage<T>(
        {
            type: kind,
            request_id: requestId,
            payload,
            auth
        },
        host
    );
}
