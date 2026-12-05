import { defaultNativeHost } from './transport.js';
import type { NativeBridgeResponse } from './types.js';
import { sendAuthedNativeMessage } from './pairing.js';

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
