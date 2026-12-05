import { type GeneratePasswordRequest, type GeneratePasswordResponsePayload, generatePassword, type HealthScanResponsePayload, healthScan, checkBreaches } from '../nativeBridge.js';
import { type AutofillResult } from './autofill.js';

// ============ Password generator (bridge protocol v5) ============
export async function handleGeneratePassword(
    request: GeneratePasswordRequest
): Promise<AutofillResult<GeneratePasswordResponsePayload>> {
    try {
        // No domain policy gate for generation (no vault write), but still
        // require authenticated session via nativeBridge.sendAuthedNativeMessage.
        const response = await generatePassword(request);
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Generation failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}

/**
 * Vault health scan (Watchtower). Metadata-only reply, no origin scoping —
 * same trust level as the popup's vault listing, so no domain policy gate;
 * the host still requires an authenticated, unlocked session.
 */
export async function handleHealthScan(): Promise<AutofillResult<HealthScanResponsePayload>> {
    try {
        const response = await healthScan();
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Health scan failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}

/**
 * Breach check (Watchtower parity, protocol v9): same trust level and
 * reply shape as the offline scan; failure keeps the popup's existing
 * report rather than faking a clean vault.
 */
export async function handleCheckBreaches(): Promise<AutofillResult<HealthScanResponsePayload>> {
    try {
        const response = await checkBreaches();
        if (!response.ok) {
            return { success: false, error: response.error ?? 'Breach check failed' };
        }
        return { success: true, data: response.payload };
    } catch (error) {
        return { success: false, error: error instanceof Error ? error.message : 'Unknown error' };
    }
}
