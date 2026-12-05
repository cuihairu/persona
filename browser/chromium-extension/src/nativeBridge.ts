export interface NativeBridgeResponse<T = any> {
    request_id?: string;
    type?: string;
    ok?: boolean;
    error?: string;
    payload?: T;
}

export interface HelloResponsePayload {
    server_version?: string;
    capabilities?: string[];
    pairing_required?: boolean;
    paired?: boolean;
    session_id?: string | null;
    session_expires_at_ms?: number | null;
    /** Desktop/CLI Connect server available for unlock linkage (Batch D). */
    connect_available?: boolean;
    /** Connect server port if available. */
    connect_port?: number | null;
}

export interface SuggestionItem {
    item_id: string;
    title: string;
    username_hint?: string;
    match_strength: number;
    credential_type?: string;
    /** Stage 4 (protocol v7+): identity name owning the credential. */
    identity?: string;
}

/** Stage 4 (protocol v7+): the bridge's identity-level context suggestion. */
export interface ContextSuggestion {
    identity: string;
    score: number;
    reason: string;
}

export interface SuggestionsPayload {
    items: SuggestionItem[];
    suggesting_for: string;
    /** Omitted by the bridge when there is no candidate (v7 shape unchanged). */
    context?: ContextSuggestion;
}

export interface FillPayload {
    username?: string;
    password?: string;
}

export interface StatusPayload {
    locked: boolean;
    active_identity?: string;
    active_identity_name?: string;
    /** Desktop/CLI Connect server available for unlock linkage (Batch D). */
    connect_available?: boolean;
    /** Connect server port if available. */
    connect_port?: number | null;
}

/** Bridge status snapshot shared by popup/background (the HTTP probe of the former bridge.ts is gone —
 * that endpoint never had a server implementation, the extension uses the native messaging channel only). */
export interface BridgeStatus {
    connected: boolean;
    endpoint: string;
    lastChecked: number;
    message?: string;
    payload?: StatusPayload;
}

// ============ Passkeys (bridge protocol v2) ============

export interface PasskeyListItem {
    id: string;
    rp_id: string;
    user_name?: string;
    user_display_name?: string;
    identity_name?: string;
    created_at: number;
}

export interface PasskeyListResponsePayload {
    items: PasskeyListItem[];
}

export interface PasskeyCreateResponsePayload {
    item_id: string;
    credential_id_b64: string;
    attestation_object_b64: string;
    client_data_json_b64: string;
    transports: string[];
}

export interface PasskeyAssertResponsePayload {
    item_id: string;
    credential_id_b64: string;
    authenticator_data_b64: string;
    signature_der_b64: string;
    user_handle_b64: string;
}

/** Payload built by the MAIN-world WebAuthn hook (webauthnHook.ts). */
export interface PasskeyCreateRequest {
    origin: string;
    user_gesture: boolean;
    /** PublicKeyCredentialCreationOptions with BufferSource fields b64url-encoded */
    request_json: Record<string, any>;
    /** Raw clientDataJSON bytes the authenticator will sign over */
    client_data_json_b64: string;
}

export interface PasskeyAssertRequest {
    origin: string;
    user_gesture: boolean;
    item_id: string;
    client_data_json_b64: string;
    user_verification: boolean;
}

// ============ Vault write path (bridge protocol v4) ============

export interface FindForSaveMatch {
    item_id: string;
    name: string;
    username?: string;
}

export interface FindForSaveResponsePayload {
    matches: FindForSaveMatch[];
}

export interface SaveCredentialRequest {
    origin: string;
    user_gesture: boolean;
    /** Present ⇒ update that item's password; absent ⇒ create a new item. */
    item_id?: string;
    username?: string;
    password: string;
    name_hint?: string;
}

export interface SaveCredentialResponsePayload {
    item_id: string;
    action: 'created' | 'updated';
    name: string;
}

// ============ Item edit (EXT-1P-051, bridge protocol v9) ============

export interface UpdateItemRequest {
    item_id: string;
    /** Must ride an explicit Save click — the host refuses silent writes. */
    user_gesture: boolean;
    /** Present ⇒ replace; blank ⇒ clear the field. */
    title?: string;
    username?: string;
    url?: string;
    /** Present ⇒ replace the whole tag list (empty clears). */
    tags?: string[];
    /** New password for a Password item — merged, siblings survive. */
    password?: string;
    /**
     * Full payload replace as an externally-tagged CredentialData
     * (`{"SshKey": {...}}`); the variant must match the item's kind.
     * Only send this when the face edits every payload field.
     */
    data?: Record<string, unknown>;
}

export interface UpdateItemResponsePayload {
    item_id: string;
    /** Blocks the host applied, in order. */
    updated: string[];
}

// ============ Item create (EXT-1P-052, bridge protocol v10) ============

export interface CreateItemRequest {
    /** Must ride an explicit Save click — the host refuses silent creates. */
    user_gesture: boolean;
    title: string;
    username?: string;
    url?: string;
    tags?: string[];
    /**
     * The payload as an externally-tagged CredentialData
     * (`{"SecureNote": {...}}`) — the variant IS the kind, and a create
     * picks the kind once (update_item can never change it).
     */
    data: Record<string, unknown>;
}

export interface CreateItemResponsePayload {
    item_id: string;
    name: string;
}

// ============ Password generator (bridge protocol v5) ============

export interface GeneratePasswordRequest {
    /** Total password length (default 16). */
    length?: number;
    /** Include lowercase (default true). */
    include_lowercase?: boolean;
    /** Include uppercase (default true). */
    include_uppercase?: boolean;
    /** Include digits (default true). */
    include_digits?: boolean;
    /** Include symbols (default true). */
    include_symbols?: boolean;
    /** Pronounceable alternating consonant/vowel pattern (default false). */
    pronounceable?: boolean;
    /** Diceware-style passphrase word count (3-10). Overrides length/sets. */
    words?: number;
}

export interface GeneratePasswordResponsePayload {
    password: string;
}

// ============ Vault health scan (bridge protocol v8) ============

/** One flagged credential. Metadata only — no secret material. */
export interface HealthScanIssue {
    item_id: string;
    name: string;
    severity: 'high' | 'medium' | 'low';
    detail: string;
    /** WeakPassword only: the zxcvbn score (0-4) the password scored. */
    score?: number;
    /** ReusedPassword only: how many credentials share the secret. */
    group_size?: number;
    /** TwoFactorAvailable only: normalized site key (TLD+1). */
    site?: string;
    /** StaleUnchanged only: days since the last update. */
    days?: number;
    /** BreachedPassword only: how many corpus breaches contain the secret. */
    breach_count?: number;
}

export interface HealthScanResponsePayload {
    scanned_at: string;
    total_credentials: number;
    weak: HealthScanIssue[];
    reused: HealthScanIssue[];
    no_totp: HealthScanIssue[];
    stale: HealthScanIssue[];
    /** stored site URLs riding plain HTTP ("unsecure website" rule) */
    insecure?: HealthScanIssue[];
    /** check_breaches only: entries whose secret appears in the breach corpus. */
    breached?: HealthScanIssue[];
    counts: Record<string, number>;
    /** `skipped`: offline scan (no breach corpus consulted). `checked`:
     * the k-anonymity corpus was queried. `unavailable`: the checker could
     * not be constructed; the reply is the offline scan. */
    breach_status: string;
}

/** `autolock_response`: the configured idle auto-lock timeout in seconds
 * (0 = never lock — the CLI's "never" preset; 1Password's "immediately"
 * tier has no representable value on this daemon). */
export interface AutolockResponsePayload {
    inactivity_timeout_secs: number;
}

// ============ Cloud sync bootstrap (bridge protocol v6, M5 batch 1) ============

export interface SyncConnectRequest {
    /** Must come from an explicit user action — this hands out vault keys. */
    user_gesture: boolean;
}

/** `sync_connect_response`: the three connection parameters the extension needs for its HTTP-direct
 * data plane, plus the device identity. Sensitive material goes only into chrome.storage.session (memory area), never to disk. */
export interface SyncConnectPayload {
    server_url: string;
    token: string;
    device_id: string;
    device_name: string;
    /** Group key as hex (same encoding as the desktop sync_group_store). */
    group_key_hex: string;
}

/**
 * Fetch the cloud sync parameters from the local bridge (gated three ways: paired session + HMAC + user_gesture).
 * On success the extension connects directly to the server's /api/v1/sync/* (leaving the native messaging bridge).
 */
export async function syncConnect(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<SyncConnectPayload>> {
    return sendAuthedNativeMessage<SyncConnectPayload>(
        'sync_connect',
        { user_gesture: true },
        host
    );
}

// ============ Account domain (bridge protocol v7, M5 batch 2) ============

export interface AccountLoginRequest {
    account_id: string;
    password: string;
    device_name: string;
    user_gesture: boolean;
}

/** `account_login_response`: the SRP orchestration result. The token itself is written straight to the host
 * keyring and never travels over the bridge protocol — the extension only sees the expiry and session fingerprint. */
export interface AccountLoginPayload {
    expires_in_secs: number;
    session_key_fingerprint: string;
}

export interface AccountStatusPayload {
    has_session: boolean;
    server_configured: boolean;
}

export interface AccountLogoutPayload {
    revoked_on_server: boolean;
}

/**
 * SRP account login (both challenge/verify hops and the M2 verification run entirely in host Rust code).
 * Must be triggered by an explicit user click — trading a password for a session token is a sensitive operation.
 */
export async function accountLogin(
    request: Omit<AccountLoginRequest, 'user_gesture'>,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<AccountLoginPayload>> {
    return sendAuthedNativeMessage<AccountLoginPayload>(
        'account_login',
        { ...request, user_gesture: true },
        host
    );
}

/** Query whether a local account session exists + server configuration status (lightweight, safe while logged out). */
export async function accountStatus(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<AccountStatusPayload>> {
    return sendAuthedNativeMessage<AccountStatusPayload>('account_status', {}, host);
}

// ============ Cloud sync write path (bridge protocol v7, M5 batch 3) ============

/** `sync_push_now_response`: counter summary mirroring core's SyncNowReport fields. */
export interface SyncPushNowPayload {
    pulled: number;
    materialized: number;
    conflicts: number;
    pending_identity: number;
    pushed: number;
    backfilled: number;
}

/**
 * Sync now (write path): the host runs the backfill+pull/materialize/push cycle and pushes the
 * primary vault (including extension-side writes persisted via save_credential) to the cloud. Requires an explicit user trigger.
 */
export async function syncPushNow(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<SyncPushNowPayload>> {
    return sendAuthedNativeMessage<SyncPushNowPayload>(
        'sync_push_now',
        { user_gesture: true },
        host
    );
}

/**
 * Conflict resolution (M5 batch 4): adopt one of the two concurrent versions (adopt_op_id = op id of the
 * losing copy; the remaining versions drop out of the view once adopted). Requires an explicit user trigger.
 */
export async function syncResolveConflict(
    itemId: string,
    adoptOpId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<{ resolved: boolean }>> {
    return sendAuthedNativeMessage<{ resolved: boolean }>(
        'sync_resolve_conflict',
        { item_id: itemId, adopt_op_id: adoptOpId, user_gesture: true },
        host
    );
}

/** Logout: revoke the server session host-side (best-effort) + clear the keyring token. */
export async function accountLogout(
    accountId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<AccountLogoutPayload>> {
    return sendAuthedNativeMessage<AccountLogoutPayload>(
        'account_logout',
        { account_id: accountId, user_gesture: true },
        host
    );
}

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

function defaultNativeHost(): string {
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
const PAIRING_STORAGE_KEY = 'persona_native_pairing_v1';

function generateRequestId(): string {
    return crypto.randomUUID?.() ?? String(Date.now());
}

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

async function sendAuthedNativeMessage<T = any>(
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

/**
 * Get autofill suggestions for the given origin.
 */
export async function getSuggestions(
    origin: string,
    formType = 'login',
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<SuggestionsPayload>> {
    return sendAuthedNativeMessage<SuggestionsPayload>(
        'get_suggestions',
        {
            origin,
            form_type: formType
        },
        host
    );
}

/**
 * Request credential fill for a specific item.
 * @param origin - Page origin (e.g., "https://github.com")
 * @param itemId - UUID of the credential to fill
 * @param userGesture - Whether this was triggered by explicit user action
 */
export async function requestFill(
    origin: string,
    itemId: string,
    userGesture = true,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<FillPayload>> {
    return sendAuthedNativeMessage<FillPayload>(
        'request_fill',
        {
            origin,
            item_id: itemId,
            user_gesture: userGesture
        },
        host
    );
}

/**
 * Request TOTP code for a specific item.
 */
export async function getTotp(
    origin: string,
    itemId: string,
    userGesture = true,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<{ code: string; remaining_seconds: number; period: number }>> {
    return sendAuthedNativeMessage(
        'get_totp',
        {
            origin,
            item_id: itemId,
            user_gesture: userGesture
        },
        host
    );
}

/**
 * Fields the copy command accepts. Card fields ride the same command —
 * CVV is copy-only by design (it is never rendered anywhere).
 */
export type CopyField =
    | 'password'
    | 'username'
    | 'totp'
    | 'card_number'
    | 'cardholder_name'
    | 'expiry_date'
    | 'cvv'
    /** API credential machine secrets (EXT-1P-028) — copy is their use */
    | 'api_key'
    | 'api_secret'
    | 'token'
    /** SSH public key (EXT-1P-049) — public material; no private arm */
    | 'ssh_public_key'
    /** structured custom fields — `custom:<field-id>` from fields[] */
    | `custom:${string}`;

/**
 * Request copy to clipboard (handled by native app).
 */
export async function copyToClipboard(
    origin: string,
    itemId: string,
    field: CopyField,
    userGesture = true,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<{ copied: boolean; clear_after_seconds?: number }>> {
    return sendAuthedNativeMessage(
        'copy',
        {
            origin,
            item_id: itemId,
            field,
            user_gesture: userGesture
        },
        host
    );
}

/** Display face of one vault item (get_item_detail, protocol v9). No
 * secret material: passwords/TOTP codes stay behind copy/get_totp and the
 * CVV is absent entirely. */
export interface GetItemDetailResponsePayload {
    item_id: string;
    name: string;
    credential_type: string;
    username?: string;
    url?: string;
    is_favorite: boolean;
    has_totp: boolean;
    /** RFC3339 creation timestamp (metadata footer). */
    created_at: string;
    /** RFC3339 last-modification timestamp. */
    updated_at: string;
    /** RFC3339 last-access timestamp; absent when the item was never read. */
    last_used_at?: string;
    /** Structured custom fields. `value` is omitted for concealed entries
     * (copy-only via `custom:<id>`); absent/empty for items without any. */
    fields?: Array<{
        id: string;
        label: string;
        value?: string;
        field_type: 'text' | 'concealed' | 'date';
        section?: string;
    }>;
    card?: {
        card_number: string;
        cardholder_name: string;
        expiry_date: string;
        bank_name?: string;
        card_type?: string;
    };
    /** Identity face (EXT-1P-028): structured personal fields. Present
     * only for identity items; optional keys are omitted when blank. No
     * copy roles ride these — display-only in the pane. */
    identity?: {
        first_name: string;
        last_name: string;
        username?: string;
        email?: string;
        phone?: string;
        birthday?: string;
        address?: string;
        id_number?: string;
        passport_number?: string;
        driver_license?: string;
        tax_id?: string;
        organization?: string;
        job_title?: string;
    };
    /** Secure-note body (EXT-1P-028): the per-item-key encrypted payload,
     * read-only in the pane. Absent for non-note items and blank bodies. */
    secure_note?: {
        note: string;
    };
    /** API credential fields (EXT-1P-028). Key/secret/token are copy-only
     * machine secrets (masked display); permissions/expiry display-only.
     * Absent for non-key items; blank optionals are omitted. */
    api_key?: {
        api_key: string;
        api_secret?: string;
        token?: string;
        permissions?: string[];
        expires_at?: string;
    };
    /** SSH key face (EXT-1P-049): public material only — no private key
     * field exists on this block. Fingerprint absent when the stored
     * public line is unparseable. */
    ssh_key?: {
        key_type: string;
        public_key: string;
        fingerprint?: string;
    };
}

/**
 * Read one item's display fields for the detail pane. Requires an
 * authenticated session and the item's identity to be active.
 */
export async function getItemDetail(
    itemId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<GetItemDetailResponsePayload>> {
    return sendAuthedNativeMessage<GetItemDetailResponsePayload>(
        'get_item_detail',
        { item_id: itemId },
        host
    );
}

// ============ Local vault list (bridge protocol v11, EXT-1P-055) ============

/** One metadata row of the local vault list. No secret material —
 * passwords/TOTP codes stay behind copy/get_totp/get_item_detail. */
export interface ListItem {
    item_id: string;
    name: string;
    /** Lowercase wire kind, same convention as SuggestionItem. */
    credential_type: string;
    username_hint?: string;
    url?: string;
    is_favorite: boolean;
    has_totp: boolean;
    /** RFC3339 last-modification timestamp (the list's sort key). */
    updated_at: string;
    /** The item's real vault tags (additive v11 field). Absent on tag-less
     * rows and on bridges predating the field — the tag bar then stays
     * empty instead of inventing entries. */
    tags?: string[];
}

export interface ListItemsResponsePayload {
    items: ListItem[];
    /** Full filtered count, even when the reply stopped at the host cap. */
    total: number;
    /** True when the host stopped at its 500-row defensive cap; `query`
     * is the intended large-vault navigation. */
    truncated: boolean;
}

/**
 * List the active identity's vault items (metadata only) straight from the
 * local vault — the popup's list face that works without a Connect server.
 * Session-gated, not gesture-gated (same class as get_suggestions); a
 * locked vault refuses — the popup routes that to the lock CTA.
 */
export async function listItems(
    query?: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<ListItemsResponsePayload>> {
    return sendAuthedNativeMessage<ListItemsResponsePayload>(
        'list_items',
        { query },
        host
    );
}

export interface BridgeAttachmentPayload {
    id: string;
    filename: string;
    mime_type: string;
    size: number;
    is_encrypted: boolean;
    created_at: string;
}

export interface ListAttachmentsResponsePayload {
    item_id: string;
    attachments: BridgeAttachmentPayload[];
}

/**
 * List an item's attachments (metadata only — bytes ride
 * downloadAttachment). Session-gated; the item's identity must be active.
 */
export async function listAttachments(
    itemId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<ListAttachmentsResponsePayload>> {
    return sendAuthedNativeMessage<ListAttachmentsResponsePayload>(
        'list_attachments',
        { item_id: itemId },
        host
    );
}

export interface DownloadAttachmentResponsePayload {
    attachment_id: string;
    filename: string;
    mime_type: string;
    size: number;
    data_b64: string;
}

/**
 * Download one attachment's decrypted content as base64. Copy-class read
 * (gesture required, size-capped native-side).
 */
export async function downloadAttachment(
    attachmentId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<DownloadAttachmentResponsePayload>> {
    return sendAuthedNativeMessage<DownloadAttachmentResponsePayload>(
        'download_attachment',
        { attachment_id: attachmentId, user_gesture: true },
        host
    );
}

export interface DeleteAttachmentResponsePayload {
    deleted: boolean;
    attachment_id: string;
}

/**
 * Delete one attachment (blob + metadata). Write path, gesture required.
 */
export async function deleteAttachment(
    attachmentId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<DeleteAttachmentResponsePayload>> {
    return sendAuthedNativeMessage<DeleteAttachmentResponsePayload>(
        'delete_attachment',
        { attachment_id: attachmentId, user_gesture: true },
        host
    );
}

export interface ListAttachmentItemsResponsePayload {
    /** Item ids carrying at least one active attachment on this device
     * (the Documents sidebar bucket; device-local — blobs do not sync). */
    item_ids: string[];
}

/**
 * List the item ids that carry attachments on this device (the popup
 * Documents sidebar bucket). Read-only, session-gated.
 */
export async function listAttachmentItems(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<ListAttachmentItemsResponsePayload>> {
    return sendAuthedNativeMessage<ListAttachmentItemsResponsePayload>(
        'list_attachment_items',
        {},
        host
    );
}

export interface SetFavoriteResponsePayload {
    item_id: string;
    favorite: boolean;
}

/**
 * Set an item's favorite flag (the star). Explicit target value, gesture
 * required — the native side writes the vault. Requires an authenticated
 * session and the item's identity to be active.
 */
export async function setFavorite(
    itemId: string,
    favorite: boolean,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<SetFavoriteResponsePayload>> {
    return sendAuthedNativeMessage<SetFavoriteResponsePayload>(
        'set_favorite',
        { item_id: itemId, favorite, user_gesture: true },
        host
    );
}

// ============ Passkeys (bridge protocol v2) ============

/**
 * List passkeys for a relying party (non-sensitive summaries only).
 * @param rpId - Optional RP id; defaults to the origin's effective domain
 */
export async function passkeyList(
    origin: string,
    rpId?: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<PasskeyListResponsePayload>> {
    return sendAuthedNativeMessage<PasskeyListResponsePayload>(
        'passkey_list',
        {
            origin,
            user_gesture: true,
            rp_id: rpId
        },
        host
    );
}

/**
 * Create a passkey for the active identity.
 * @param request - Options serialized by the MAIN-world hook
 */
export async function passkeyCreate(
    request: PasskeyCreateRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<PasskeyCreateResponsePayload>> {
    return sendAuthedNativeMessage<PasskeyCreateResponsePayload>('passkey_create', request, host);
}

/**
 * Sign a WebAuthn assertion with a specific passkey.
 */
export async function passkeyAssert(
    request: PasskeyAssertRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<PasskeyAssertResponsePayload>> {
    return sendAuthedNativeMessage<PasskeyAssertResponsePayload>('passkey_assert', request, host);
}

// ============ Vault write path (bridge protocol v4) ============

/**
 * Look up existing password items for this host+username so the save bar can
 * offer "update" instead of piling up duplicates. Metadata only — no secrets.
 */
export async function findForSave(
    origin: string,
    username?: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<FindForSaveResponsePayload>> {
    return sendAuthedNativeMessage<FindForSaveResponsePayload>(
        'find_for_save',
        {
            origin,
            username
        },
        host
    );
}

/**
 * Save (create) or update a login with a password captured from a submitted
 * form. Must ride an explicit user click on the save bar — the host refuses
 * silent writes (`user_gesture_required`).
 */
export async function saveCredential(
    request: SaveCredentialRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<SaveCredentialResponsePayload>> {
    return sendAuthedNativeMessage<SaveCredentialResponsePayload>('save_credential', request, host);
}

/**
 * Edit one existing item (EXT-1P-051). Every block is optional — absent
 * means untouched. Must ride an explicit Save click (`user_gesture`).
 */
export async function updateItem(
    request: UpdateItemRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<UpdateItemResponsePayload>> {
    return sendAuthedNativeMessage<UpdateItemResponsePayload>('update_item', request, host);
}

/**
 * Create one new vault item via the bridge (EXT-1P-052, protocol v10).
 * Vault write — popup-only surface, requires authenticated session plus a
 * desktop approval the host raises on its own.
 */
export async function createItem(
    request: CreateItemRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<CreateItemResponsePayload>> {
    return sendAuthedNativeMessage<CreateItemResponsePayload>('create_item', request, host);
}

// ============ Password generator (bridge protocol v5) ============

/**
 * Generate a password or passphrase via the bridge.
 * No vault write — pure generation. Requires authenticated session.
 */
export async function generatePassword(
    request: GeneratePasswordRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<GeneratePasswordResponsePayload>> {
    return sendAuthedNativeMessage<GeneratePasswordResponsePayload>('generate_password', request, host);
}

/**
 * Run the vault health scan (Watchtower) via the bridge and return the
 * bucketed, metadata-only report. Requires an authenticated, unlocked
 * session; the reply never contains secret material.
 */
export async function healthScan(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<HealthScanResponsePayload>> {
    return sendAuthedNativeMessage<HealthScanResponsePayload>('health_scan', {}, host);
}

/**
 * Breach check (bridge protocol v9, explicit opt-in like the CLI's
 * `--check-breaches`): rerun the Watchtower scan with the breach rule
 * enabled. Only 5-char SHA-1 prefixes ever leave the machine — never
 * secret material — and the reply stays metadata-only.
 */
export async function checkBreaches(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<HealthScanResponsePayload>> {
    return sendAuthedNativeMessage<HealthScanResponsePayload>('check_breaches', {}, host);
}

// ============ Auto-lock settings (bridge protocol v9) ============

/**
 * Read the configured idle auto-lock timeout. Config metadata — no
 * session required (the same class as hello/status).
 */
export async function getAutolock(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<AutolockResponsePayload>> {
    return sendNativeMessage<AutolockResponsePayload>({
        type: 'get_autolock',
        request_id: generateRequestId(),
        payload: {}
    }, host);
}

/**
 * Persist the idle auto-lock timeout (seconds; 0 = never lock) to the
 * CLI/desktop config and apply it to the running daemon. Requires an
 * authenticated session — it changes the daemon's security posture.
 */
export async function setAutolock(
    inactivityTimeoutSecs: number,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<AutolockResponsePayload>> {
    return sendAuthedNativeMessage<AutolockResponsePayload>(
        'set_autolock',
        { inactivity_timeout_secs: inactivityTimeoutSecs },
        host
    );
}

/** Reply payload for `lock_now`. */
export interface LockNowResponsePayload {
    locked: boolean;
}

/**
 * Lock the vault now (1Password topbar lock parity): the daemon clears
 * its master-password state, so status flips to locked and every
 * unlocked path refuses until a re-unlock. Requires an authenticated
 * session — flipping the daemon's security posture must be paired.
 */
export async function lockNow(
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<LockNowResponsePayload>> {
    return sendAuthedNativeMessage<LockNowResponsePayload>('lock_now', {}, host);
}
