import { type FindForSaveResponsePayload, findForSave, type SaveCredentialRequest, type SaveCredentialResponsePayload, saveCredential, type UpdateItemRequest, type UpdateItemResponsePayload, updateItem, type CreateItemRequest, type CreateItemResponsePayload, createItem } from '../nativeBridge.js';
import { type PendingSaveEntry, stashPendingSave } from '../pendingSave.js';
import { type AutofillResult, policyRejection } from './autofill.js';

// ============ Vault write path (bridge protocol v4) ============

/**
 * Existing password items for this host+username (metadata only) — lets the
 * save bar offer "update" instead of stacking duplicates.
 */
export async function handleFindForSave(
    origin: string,
    username?: string
): Promise<AutofillResult<FindForSaveResponsePayload>> {
    try {
        const policyError = await policyRejection(origin);
        if (policyError) return { success: false, error: policyError };

        const response = await findForSave(origin, username);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Failed to look up existing items' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}

/**
 * Save/update a captured login. Same strict gate as fills (blocked AND
 * suspicious both refuse): writing a password to a phishing lookalike is as
 * harmful as filling one there. The explicit save-bar click is the user
 * gesture the host requires.
 */
/**
 * Hold a captured proposal for the next page load of the same origin. The
 * content script only stashes after its own policy gate passed, and the
 * entry is origin-bound + TTL-bounded in `pendingSave.ts`, so this stays a
 * plain memory write.
 */
export async function handleStashPendingSave(entry: PendingSaveEntry) {
    if (!entry?.origin || !entry?.password) return { duplicate: false };
    return stashPendingSave(entry);
}

export async function handleSaveCredential(
    request: SaveCredentialRequest
): Promise<AutofillResult<SaveCredentialResponsePayload>> {
    try {
        const policyError = await policyRejection(request.origin);
        if (policyError) return { success: false, error: policyError };

        const response = await saveCredential(request);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Save failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}

// ============ Item edit (EXT-1P-051, bridge protocol v9) ============
export async function handleUpdateItem(
    request: UpdateItemRequest
): Promise<AutofillResult<UpdateItemResponsePayload>> {
    try {
        const response = await updateItem(request);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Edit failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}

// Item create (EXT-1P-052, bridge protocol v10): popup-only surface (the
// "+" pane sends a form the user just typed), so like the edit relay there
// is no page-origin policy line — creates never come from page context.
export async function handleCreateItem(
    request: CreateItemRequest
): Promise<AutofillResult<CreateItemResponsePayload>> {
    try {
        const response = await createItem(request);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Create failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}
