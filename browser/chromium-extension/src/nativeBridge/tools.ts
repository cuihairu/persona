import { defaultNativeHost, sendNativeMessage, generateRequestId } from './transport.js';
import type { NativeBridgeResponse } from './types.js';
import { sendAuthedNativeMessage } from './pairing.js';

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
