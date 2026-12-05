import { type BridgeStatus, sendNativeMessage } from '../nativeBridge.js';
import { STORAGE_KEY } from './keys.js';

export async function handleBridgePing(endpoint?: string): Promise<BridgeStatus> {
    const status = await pingAnyBridge(endpoint);
    await chrome.storage.local.set({ [STORAGE_KEY]: status });
    await broadcastStatus(status);
    return status;
}

async function pingAnyBridge(endpoint?: string): Promise<BridgeStatus> {
    // the native messaging channel is the only one (the HTTP probe endpoint never had a server implementation and was removed);
    // the endpoint parameter is kept for compatibility with the value the popup passes — any non-native value falls back to the default host
    const normalized = endpoint?.trim();
    if (normalized && normalized !== 'native' && !normalized.startsWith('native:')) {
        return pingNative(undefined);
    }
    return pingNative(normalized);
}

async function pingNative(endpoint?: string): Promise<BridgeStatus> {
    const now = Date.now();
    const host = endpoint?.startsWith('native:') ? endpoint.slice('native:'.length) : 'com.persona.native';
    const requestId = crypto.randomUUID?.() ?? String(now);
    const response = await sendNativeMessage(
        {
            type: 'status',
            request_id: requestId,
            payload: {}
        },
        host
    );

    if (!response?.ok) {
        return {
            connected: false,
            endpoint: `native:${host}`,
            lastChecked: now,
            message: response?.error ?? 'Native bridge unavailable'
        };
    }

    const locked = Boolean((response as any)?.payload?.locked);
    const activeIdentity = (response as any)?.payload?.active_identity;
    const message = locked
        ? 'Locked (set PERSONA_MASTER_PASSWORD for CLI bridge)'
        : activeIdentity
        ? `Unlocked (active=${activeIdentity})`
        : 'Unlocked';

    return {
        connected: true,
        endpoint: `native:${host}`,
        lastChecked: now,
        message,
        payload: response?.payload as any
    };
}

async function broadcastStatus(status: BridgeStatus) {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    for (const tab of tabs) {
        if (!tab.id) continue;
        chrome.tabs
            .sendMessage(tab.id, { type: 'persona_status', status })
            .catch(() => {
                /* Ignore tabs without the content script */
            });
    }
}
