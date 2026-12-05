import { AUTOFILL_SETTINGS_KEY, DEFAULT_AUTOFILL_SETTINGS } from './settings.js';
import { buildMenuEntries, parseMenuAction } from './contextMenu.js';
import { listAttachments, downloadAttachment, deleteAttachment, listAttachmentItems, getAutolock, setAutolock, lockNow } from './nativeBridge.js';
import { isIncognitoSender } from './incognito.js';
import { takePendingSave, clearPendingSave } from './pendingSave.js';
import { STORAGE_KEY, DEFAULT_NATIVE_ENDPOINT, POLICY_KEY, FORMS_KEY } from './background/keys.js';
import { refreshContextMenu, rebuildContextMenuFromCache } from './background/menu.js';
import { handleCopy, handleGetSuggestions, handleRequestFill, handleGetTotp } from './background/autofill.js';
import { handleBridgePing } from './background/connection.js';
import { updateFormsSnapshot, getPolicies, handlePolicyUpdate, handlePolicyRemoval } from './background/policy.js';
import { handlePasskeyList, handlePasskeyCreate, handlePasskeyAssert } from './background/passkeys.js';
import { handleFindForSave, handleSaveCredential, handleUpdateItem, handleCreateItem, handleStashPendingSave } from './background/writes.js';
import { handleGeneratePassword, handleHealthScan, handleCheckBreaches } from './background/tools.js';

chrome.runtime.onInstalled.addListener(() => {
    console.log('Persona extension installed');
    // Seed status so the popup can show something before the first button click.
    chrome.storage.local.set({
        [STORAGE_KEY]: {
            connected: false,
            endpoint: DEFAULT_NATIVE_ENDPOINT,
            lastChecked: Date.now(),
            message: 'Bridge not contacted yet'
        },
        [POLICY_KEY]: []
    });

    chrome.storage.local.get(AUTOFILL_SETTINGS_KEY, (value) => {
        if (value?.[AUTOFILL_SETTINGS_KEY]) return;
        chrome.storage.local.set({ [AUTOFILL_SETTINGS_KEY]: DEFAULT_AUTOFILL_SETTINGS });
    });

    refreshContextMenu(buildMenuEntries([]));
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
    const action = parseMenuAction(typeof info.menuItemId === 'string' ? info.menuItemId : '');
    if (!action || !tab?.id) return;
    const origin = tab.url ?? info.pageUrl ?? '';

    if (action.action === 'popup') {
        // openPopup is Chrome 127+; on older builds fall back to the in-page
        // search overlay so the entry never dead-ends
        const openPopup = (chrome.action as { openPopup?: () => void }).openPopup;
        if (typeof openPopup === 'function') {
            openPopup.call(chrome.action);
        } else {
            chrome.tabs.sendMessage(tab.id, { type: 'persona_open_search' }).catch(() => {});
        }
        return;
    }

    if (action.action === 'fill') {
        const type = action.kind === 'totp'
            ? 'persona_popup_fill_totp'
            : action.kind === 'card'
                ? 'persona_popup_fill_card'
                : 'persona_popup_fill_password';
        chrome.tabs.sendMessage(tab.id, { type, itemId: action.itemId }).catch(() => {});
        return;
    }

    // copy rides the same native clipboard path as the popup copy button
    // (right-click is a user gesture)
    void handleCopy(origin, action.itemId, action.kind, true);
});

void rebuildContextMenuFromCache();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type === 'persona_ping') {
        handleBridgePing(message?.endpoint).then(sendResponse);
        return true; // keep channel open for async response
    }

    if (message?.type === 'persona_status_request') {
        chrome.storage.local.get(STORAGE_KEY, (value) => {
            sendResponse(value?.[STORAGE_KEY]);
        });
        return true;
    }

    if (message?.type === 'persona_forms_snapshot') {
        // The content script runs in every frame (batch B); frameId 0 is the
        // top document. Snapshots are kept per frame so an ad iframe can't
        // overwrite what the popup shows for the page.
        void updateFormsSnapshot(message.host, message.forms, sender?.frameId ?? 0);
        return false;
    }

    if (message?.type === 'persona_forms_request') {
        chrome.storage.local.get(FORMS_KEY, (value) => {
            sendResponse(value?.[FORMS_KEY]);
        });
        return true;
    }

    if (message?.type === 'persona_domain_policies_get') {
        getPolicies().then((policies) => sendResponse(policies));
        return true;
    }

    if (message?.type === 'persona_domain_trust') {
        handlePolicyUpdate(message.host, message.trust, message.note).then((policies) => sendResponse(policies));
        return true;
    }

    if (message?.type === 'persona_domain_remove') {
        handlePolicyRemoval(message.host).then((policies) => sendResponse(policies));
        return true;
    }

    // ============ Autofill API ============

    // Get autofill suggestions for current page
    if (message?.type === 'persona_get_suggestions') {
        handleGetSuggestions(message.origin, message.formType).then(sendResponse);
        return true;
    }

    // Request credential fill
    if (message?.type === 'persona_request_fill') {
        handleRequestFill(message.origin, message.itemId, message.userGesture).then(sendResponse);
        return true;
    }

    // Get TOTP code
    if (message?.type === 'persona_get_totp') {
        handleGetTotp(message.origin, message.itemId, message.userGesture).then(sendResponse);
        return true;
    }

    // Copy to clipboard
    if (message?.type === 'persona_copy') {
        handleCopy(message.origin, message.itemId, message.field, message.userGesture).then(sendResponse);
        return true;
    }

    // ============ Passkeys (bridge protocol v2) ============

    if (message?.type === 'persona_passkey_list') {
        handlePasskeyList(message.origin, message.rpId).then(sendResponse);
        return true;
    }

    if (message?.type === 'persona_passkey_create') {
        handlePasskeyCreate(message.request).then(sendResponse);
        return true;
    }

    if (message?.type === 'persona_passkey_assert') {
        handlePasskeyAssert(message.request).then(sendResponse);
        return true;
    }

    // ============ Vault write path (bridge protocol v4) ============

    if (message?.type === 'persona_find_for_save') {
        handleFindForSave(message.origin, message.username).then(sendResponse);
        return true;
    }

    if (message?.type === 'persona_save_credential') {
        handleSaveCredential(message.request).then(sendResponse);
        return true;
    }

    // Item edit (EXT-1P-051, bridge protocol v9): popup-only surface (the
    // edit pane sends an explicit item_id it already shows), so unlike the
    // save bar there is no page-origin policy line here.
    if (message?.type === 'persona_update_item') {
        handleUpdateItem(message.request).then(sendResponse);
        return true;
    }

    if (message?.type === 'persona_create_item') {
        handleCreateItem(message.request).then(sendResponse);
        return true;
    }

    // ============ Password generator (bridge protocol v5) ============

    if (message?.type === 'persona_generate_password') {
        handleGeneratePassword(message.request).then(sendResponse);
        return true;
    }

    // ============ Vault health scan (bridge protocol v8) ============

    if (message?.type === 'persona_health_scan') {
        handleHealthScan().then(sendResponse);
        return true;
    }

    // Breach check (bridge protocol v9): explicit opt-in rerun of the
    // Watchtower scan with the breach rule on — same trust level as the
    // offline scan, no origin scoping; the daemon side is session-gated.
    if (message?.type === 'persona_check_breaches') {
        handleCheckBreaches().then(sendResponse);
        return true;
    }

    // ============ Attachments (bridge protocol v9, EXT-1P-048) ============

    // Metadata listing: session-gated vault read, no bytes ride it.
    if (message?.type === 'persona_list_attachments') {
        listAttachments(String(message.itemId)).then(sendResponse);
        return true;
    }
    // Download: copy-class read — the daemon side is gesture-gated and
    // size-capped; the popup drives the actual file handoff.
    if (message?.type === 'persona_download_attachment') {
        downloadAttachment(String(message.attachmentId)).then(sendResponse);
        return true;
    }
    // Delete: write path, gesture-gated on the daemon side.
    if (message?.type === 'persona_delete_attachment') {
        deleteAttachment(String(message.attachmentId)).then(sendResponse);
        return true;
    }
    // Documents bucket: which items carry attachments on this device.
    if (message?.type === 'persona_list_attachment_items') {
        listAttachmentItems().then(sendResponse);
        return true;
    }

    // ============ Auto-lock settings (bridge protocol v9) ============

    // Read: config metadata, no session on the daemon side.
    if (message?.type === 'persona_get_autolock') {
        getAutolock().then(sendResponse);
        return true;
    }
    // Write: session-authenticated on the daemon side; the payload is the
    // seconds value only — no secret material rides this path.
    if (message?.type === 'persona_set_autolock') {
        setAutolock(Number(message.inactivityTimeoutSecs)).then(sendResponse);
        return true;
    }

    // Lock now (1Password topbar lock parity): session-authenticated on
    // the daemon side; the vault locks and every unlocked path refuses
    // until a re-unlock.
    if (message?.type === 'persona_lock_now') {
        lockNow().then(sendResponse);
        return true;
    }

    // Generated password fill-into-page: relay the value to the active tab's
    // content script, which writes it into the password field the user
    // focused last. Extension-internal only — the value never leaves the
    // browser process.
    // Incognito query from content scripts: the tab's own flag decides the
    // save-bar policy over there (private windows must not offer saves).
    if (message?.type === 'persona_get_incognito') {
        sendResponse({ incognito: isIncognitoSender(sender) });
        return false;
    }

    if (message?.type === 'persona_fill_generated') {
        chrome.tabs.query({ active: true, currentWindow: true }).then(async (tabs) => {
            const tabId = tabs[0]?.id;
            if (!tabId) {
                sendResponse({ ok: false, filled: false });
                return;
            }
            try {
                const res = await chrome.tabs.sendMessage(tabId, {
                    type: 'persona_fill_generated',
                    value: message.value
                });
                sendResponse(res ?? { ok: false, filled: false });
            } catch {
                // no content script in that tab (chrome://, store, …)
                sendResponse({ ok: false, filled: false });
            }
        });
        return true;
    }

    // GenFill availability probe for the popup (boolean only — no secret
    // value rides this path). Same active-tab relay as the fill itself;
    // tabs without our content script answer not fillable.
    if (message?.type === 'persona_gen_fill_probe') {
        chrome.tabs.query({ active: true, currentWindow: true }).then(async (tabs) => {
            const tabId = tabs[0]?.id;
            if (!tabId) {
                sendResponse({ ok: false, fillable: false });
                return;
            }
            try {
                const res = await chrome.tabs.sendMessage(tabId, { type: 'persona_gen_fill_probe' });
                sendResponse(res ?? { ok: false, fillable: false });
            } catch {
                sendResponse({ ok: false, fillable: false });
            }
        });
        return true;
    }

    // Pending-save hand-off across navigations (memory-backed session area).
    if (message?.type === 'persona_stash_pending_save') {
        handleStashPendingSave(message.entry)
            .then((result) => sendResponse({ success: true, data: result }))
            .catch((error) =>
                sendResponse({
                    success: false,
                    error: error instanceof Error ? error.message : 'Unknown error'
                })
            );
        return true;
    }

    if (message?.type === 'persona_take_pending_save') {
        takePendingSave(message.origin)
            .then((entry) => sendResponse({ success: true, data: entry }))
            .catch(() => sendResponse({ success: true, data: null }));
        return true;
    }

    if (message?.type === 'persona_clear_pending_save') {
        clearPendingSave()
            .then(() => sendResponse({ success: true }))
            .catch(() => sendResponse({ success: true }));
        return true;
    }

    return false;
});

chrome.action.onClicked.addListener(async () => {
    await handleBridgePing();
});

// MV3 commands API: global keyboard shortcuts
chrome.commands.onCommand.addListener((command) => {
    if (command === 'open_search') {
        void openSearchOnActiveTab();
    }
    if (command === 'fill_suggested') {
        void fillSuggestedOnActiveTab();
    }
});

async function openSearchOnActiveTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs?.[0];
    if (!tab?.id) return;
    // Send message to content script to open search overlay
    chrome.tabs.sendMessage(tab.id, { type: 'persona_open_search' }).catch(() => {
        // Content script not loaded (e.g., chrome:// page) — silently ignore
    });
}

// fill_suggested (1Password Ctrl+Shift+L habit): the keystroke is the
// user gesture. The content side owns the pick (it knows the live
// suggestion state) and routes through the same policy-checked
// requestFill path as the inline menu.
async function fillSuggestedOnActiveTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs?.[0];
    if (!tab?.id) return;
    chrome.tabs.sendMessage(tab.id, { type: 'persona_fill_suggested' }).catch(() => {
        // Content script not loaded (e.g., chrome:// page) — silently ignore
    });
}
