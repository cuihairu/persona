import { type SuggestionsPayload, getSuggestions, type FillPayload, requestFill, getTotp, type CopyField, copyToClipboard } from '../nativeBridge.js';
import { evaluateDomain } from '../domainPolicy.js';
import { getPolicies } from './policy.js';
import { SUGGESTIONS_KEY } from './keys.js';
import { rebuildContextMenuFromCache } from './menu.js';

// ============ Autofill Handlers ============
export interface AutofillResult<T = any> {
    success: boolean;
    data?: T;
    error?: string;
}

/**
 * Get autofill suggestions for a given origin. `formType` selects the
 * suggestion pool: "login" (default, URL-matched passwords/TOTP) or "card"
 * (all active bank cards, no URL filtering).
 */
export async function handleGetSuggestions(origin: string, formType = 'login'): Promise<AutofillResult<SuggestionsPayload>> {
    try {
        // Check domain policy first
        const policies = await getPolicies();
        const host = new URL(origin).hostname;
        const assessment = evaluateDomain(host, policies);

        if (assessment.risk === 'blocked') {
            return {
                success: false,
                error: 'Domain is blocked by policy'
            };
        }

        const response = await getSuggestions(origin, formType);

        if (!response.ok) {
            return {
                success: false,
                error: response.error ?? 'Failed to get suggestions'
            };
        }

        // Cache suggestions for quick access (keyed per form type so card
        // and login pools don't clobber each other)
        await chrome.storage.local.set({
            [`${SUGGESTIONS_KEY}:${formType}`]: {
                origin,
                suggestions: response.payload,
                timestamp: Date.now()
            }
        });

        // fresh pools landed: the right-click children follow them
        void rebuildContextMenuFromCache();

        return {
            success: true,
            data: response.payload
        };
    } catch (error) {
        return {
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        };
    }
}

/**
 * Request credential fill for a specific item.
 */
export async function handleRequestFill(
    origin: string,
    itemId: string,
    userGesture = false
): Promise<AutofillResult<FillPayload>> {
    try {
        // Check domain policy
        const policies = await getPolicies();
        const host = new URL(origin).hostname;
        const assessment = evaluateDomain(host, policies);

        if (assessment.risk === 'blocked') {
            return {
                success: false,
                error: 'Domain is blocked by policy'
            };
        }

        if (assessment.risk === 'suspicious') {
            return {
                success: false,
                error: `user_confirmation_required: domain flagged as suspicious (${assessment.reasons.join('; ') || host})`
            };
        }

        const response = await requestFill(origin, itemId, userGesture);

        if (!response.ok) {
            return {
                success: false,
                error: response.error ?? 'Fill request failed'
            };
        }

        return {
            success: true,
            data: response.payload
        };
    } catch (error) {
        return {
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        };
    }
}

/**
 * Get TOTP code for a credential.
 */
export async function handleGetTotp(
    origin: string,
    itemId: string,
    userGesture = false
): Promise<AutofillResult<{ code: string; remaining_seconds: number; period: number }>> {
    try {
        const policies = await getPolicies();
        const host = new URL(origin).hostname;
        const assessment = evaluateDomain(host, policies);

        if (assessment.risk === 'blocked') {
            return { success: false, error: 'Domain is blocked by policy' };
        }
        if (assessment.risk === 'suspicious') {
            return {
                success: false,
                error: `user_confirmation_required: domain flagged as suspicious (${assessment.reasons.join('; ') || host})`
            };
        }

        const response = await getTotp(origin, itemId, userGesture);

        if (!response.ok) {
            return {
                success: false,
                error: response.error ?? 'Failed to get TOTP'
            };
        }

        return {
            success: true,
            data: response.payload
        };
    } catch (error) {
        return {
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        };
    }
}

/**
 * Copy a field to clipboard.
 */
export async function handleCopy(
    origin: string,
    itemId: string,
    field: CopyField,
    userGesture = false
): Promise<AutofillResult<{ copied: boolean }>> {
    try {
        if (!origin) {
            return { success: false, error: 'Origin is required for copy requests' };
        }

        const policyError = await policyRejection(origin);
        if (policyError) return { success: false, error: policyError };

        const response = await copyToClipboard(origin, itemId, field, userGesture);

        if (!response.ok) {
            return {
                success: false,
                error: response.error ?? 'Copy failed'
            };
        }

        return {
            success: true,
            data: { copied: response.payload?.copied ?? false }
        };
    } catch (error) {
        return {
            success: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        };
    }
}

/**
 * Domain-policy gate shared by the passkey handlers: returns an error string
 * when the origin is blocked or flagged suspicious, or null to proceed.
 */
export async function policyRejection(origin: string): Promise<string | null> {
    const policies = await getPolicies();
    const host = new URL(origin).hostname;
    const assessment = evaluateDomain(host, policies);
    if (assessment.risk === 'blocked') {
        return 'Domain is blocked by policy';
    }
    if (assessment.risk === 'suspicious') {
        return `user_confirmation_required: domain flagged as suspicious (${assessment.reasons.join('; ') || host})`;
    }
    return null;
}
