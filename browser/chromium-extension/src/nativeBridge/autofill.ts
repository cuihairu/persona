import { defaultNativeHost } from './transport.js';
import type { NativeBridgeResponse, SuggestionsPayload, FillPayload } from './types.js';
import { sendAuthedNativeMessage } from './pairing.js';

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
    userGesture = false,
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
    userGesture = false,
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
    userGesture = false,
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
