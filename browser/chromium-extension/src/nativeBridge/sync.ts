import { defaultNativeHost } from './transport.js';
import type { NativeBridgeResponse } from './types.js';
import { sendAuthedNativeMessage } from './pairing.js';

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
