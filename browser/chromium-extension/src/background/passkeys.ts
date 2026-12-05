import { type PasskeyListResponsePayload, passkeyList, type PasskeyCreateRequest, type PasskeyCreateResponsePayload, passkeyCreate, type PasskeyAssertRequest, type PasskeyAssertResponsePayload, passkeyAssert } from '../nativeBridge.js';
import { type AutofillResult, policyRejection } from './autofill.js';

// ============ Passkey Handlers (bridge protocol v2) ============

/**
 * List passkeys for a relying party (non-sensitive summaries).
 */
export async function handlePasskeyList(
    origin: string,
    rpId?: string
): Promise<AutofillResult<PasskeyListResponsePayload>> {
    try {
        const policyError = await policyRejection(origin);
        if (policyError) return { success: false, error: policyError };

        const response = await passkeyList(origin, rpId);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Failed to list passkeys' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}

/**
 * Create a passkey for the active identity (the hook's confirm dialog has
 * already run — the content script only forwards after an explicit click).
 */
export async function handlePasskeyCreate(
    request: PasskeyCreateRequest
): Promise<AutofillResult<PasskeyCreateResponsePayload>> {
    try {
        const policyError = await policyRejection(request.origin);
        if (policyError) return { success: false, error: policyError };

        const response = await passkeyCreate(request);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Passkey creation failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}

/**
 * Sign a WebAuthn assertion with a user-selected passkey.
 */
export async function handlePasskeyAssert(
    request: PasskeyAssertRequest
): Promise<AutofillResult<PasskeyAssertResponsePayload>> {
    try {
        const policyError = await policyRejection(request.origin);
        if (policyError) return { success: false, error: policyError };

        const response = await passkeyAssert(request);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Passkey assertion failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}
