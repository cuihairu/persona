import { defaultNativeHost } from './transport.js';
import type { NativeBridgeResponse } from './types.js';
import { sendAuthedNativeMessage } from './pairing.js';

// ============ Vault write path (bridge protocol v4) ============
export interface FindForSaveMatch {
    item_id: string;
    name: string;
    username?: string;
}

export interface FindForSaveResponsePayload {
    matches: FindForSaveMatch[];
}

export interface SaveCredentialRequest {
    origin: string;
    user_gesture: boolean;
    /** Present ⇒ update that item's password; absent ⇒ create a new item. */
    item_id?: string;
    username?: string;
    password: string;
    name_hint?: string;
}

export interface SaveCredentialResponsePayload {
    item_id: string;
    action: 'created' | 'updated';
    name: string;
}

// ============ Item edit (EXT-1P-051, bridge protocol v9) ============
export interface UpdateItemRequest {
    item_id: string;
    /** Must ride an explicit Save click — the host refuses silent writes. */
    user_gesture: boolean;
    /** Present ⇒ replace; blank ⇒ clear the field. */
    title?: string;
    username?: string;
    url?: string;
    /** Present ⇒ replace the whole tag list (empty clears). */
    tags?: string[];
    /** New password for a Password item — merged, siblings survive. */
    password?: string;
    /**
     * Full payload replace as an externally-tagged CredentialData
     * (`{"SshKey": {...}}`); the variant must match the item's kind.
     * Only send this when the face edits every payload field.
     */
    data?: Record<string, unknown>;
}

export interface UpdateItemResponsePayload {
    item_id: string;
    /** Blocks the host applied, in order. */
    updated: string[];
}

// ============ Item create (EXT-1P-052, bridge protocol v10) ============
export interface CreateItemRequest {
    /** Must ride an explicit Save click — the host refuses silent creates. */
    user_gesture: boolean;
    title: string;
    username?: string;
    url?: string;
    tags?: string[];
    /**
     * The payload as an externally-tagged CredentialData
     * (`{"SecureNote": {...}}`) — the variant IS the kind, and a create
     * picks the kind once (update_item can never change it).
     */
    data: Record<string, unknown>;
}

export interface CreateItemResponsePayload {
    item_id: string;
    name: string;
}

/** Display face of one vault item (get_item_detail, protocol v9). No
 * secret material: passwords/TOTP codes stay behind copy/get_totp and the
 * CVV is absent entirely. */
export interface GetItemDetailResponsePayload {
    item_id: string;
    name: string;
    credential_type: string;
    username?: string;
    url?: string;
    is_favorite: boolean;
    has_totp: boolean;
    /** RFC3339 creation timestamp (metadata footer). */
    created_at: string;
    /** RFC3339 last-modification timestamp. */
    updated_at: string;
    /** RFC3339 last-access timestamp; absent when the item was never read. */
    last_used_at?: string;
    /** Structured custom fields. `value` is omitted for concealed entries
     * (copy-only via `custom:<id>`); absent/empty for items without any. */
    fields?: Array<{
        id: string;
        label: string;
        value?: string;
        field_type: 'text' | 'concealed' | 'date';
        section?: string;
    }>;
    card?: {
        card_number: string;
        cardholder_name: string;
        expiry_date: string;
        bank_name?: string;
        card_type?: string;
    };
    /** Identity face (EXT-1P-028): structured personal fields. Present
     * only for identity items; optional keys are omitted when blank. No
     * copy roles ride these — display-only in the pane. */
    identity?: {
        first_name: string;
        last_name: string;
        username?: string;
        email?: string;
        phone?: string;
        birthday?: string;
        address?: string;
        id_number?: string;
        passport_number?: string;
        driver_license?: string;
        tax_id?: string;
        organization?: string;
        job_title?: string;
    };
    /** Secure-note body (EXT-1P-028): the per-item-key encrypted payload,
     * read-only in the pane. Absent for non-note items and blank bodies. */
    secure_note?: {
        note: string;
    };
    /** API credential fields (EXT-1P-028). Key/secret/token are copy-only
     * machine secrets (masked display); permissions/expiry display-only.
     * Absent for non-key items; blank optionals are omitted. */
    api_key?: {
        api_key: string;
        api_secret?: string;
        token?: string;
        permissions?: string[];
        expires_at?: string;
    };
    /** SSH key face (EXT-1P-049): public material only — no private key
     * field exists on this block. Fingerprint absent when the stored
     * public line is unparseable. */
    ssh_key?: {
        key_type: string;
        public_key: string;
        fingerprint?: string;
    };
}

/**
 * Read one item's display fields for the detail pane. Requires an
 * authenticated session and the item's identity to be active.
 */
export async function getItemDetail(
    itemId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<GetItemDetailResponsePayload>> {
    return sendAuthedNativeMessage<GetItemDetailResponsePayload>(
        'get_item_detail',
        { item_id: itemId },
        host
    );
}

// ============ Local vault list (bridge protocol v11, EXT-1P-055) ============

/** One metadata row of the local vault list. No secret material —
 * passwords/TOTP codes stay behind copy/get_totp/get_item_detail. */
export interface ListItem {
    item_id: string;
    name: string;
    /** Lowercase wire kind, same convention as SuggestionItem. */
    credential_type: string;
    username_hint?: string;
    url?: string;
    is_favorite: boolean;
    has_totp: boolean;
    /** RFC3339 last-modification timestamp (the list's sort key). */
    updated_at: string;
    /** The item's real vault tags (additive v11 field). Absent on tag-less
     * rows and on bridges predating the field — the tag bar then stays
     * empty instead of inventing entries. */
    tags?: string[];
}

export interface ListItemsResponsePayload {
    items: ListItem[];
    /** Full filtered count, even when the reply stopped at the host cap. */
    total: number;
    /** True when the host stopped at its 500-row defensive cap; `query`
     * is the intended large-vault navigation. */
    truncated: boolean;
}

/**
 * List the active identity's vault items (metadata only) straight from the
 * local vault — the popup's list face that works without a Connect server.
 * Session-gated, not gesture-gated (same class as get_suggestions); a
 * locked vault refuses — the popup routes that to the lock CTA.
 */
export async function listItems(
    query?: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<ListItemsResponsePayload>> {
    return sendAuthedNativeMessage<ListItemsResponsePayload>(
        'list_items',
        { query },
        host
    );
}

export interface SetFavoriteResponsePayload {
    item_id: string;
    favorite: boolean;
}

/**
 * Set an item's favorite flag (the star). Explicit target value, gesture
 * required — the native side writes the vault. Requires an authenticated
 * session and the item's identity to be active.
 */
export async function setFavorite(
    itemId: string,
    favorite: boolean,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<SetFavoriteResponsePayload>> {
    return sendAuthedNativeMessage<SetFavoriteResponsePayload>(
        'set_favorite',
        { item_id: itemId, favorite, user_gesture: true },
        host
    );
}

// ============ Trash rail (bridge protocol v12, EXT-1P-066/067) ============

/** One metadata row of the Trash listing. No secret material — the restored
 * content comes back from the encrypted item row only, via restore_trashed. */
export interface DeletedItem {
    item_id: string;
    name: string;
    /** Lowercase wire kind, same convention as ListItem. */
    credential_type: string;
    /** RFC3339 soft-delete time — when the item moved to the Trash. */
    deleted_at: string;
    /** RFC3339 last-modification timestamp of the item itself. */
    updated_at: string;
}

export interface ListDeletedResponsePayload {
    items: DeletedItem[];
    /** Full filtered count, even when the reply stopped at the host cap. */
    total: number;
    truncated: boolean;
}

/**
 * List the active identity's trashed items (metadata only) straight from the
 * local vault — the Trash rail face. Session-gated, not gesture-gated (same
 * class as list_items); a locked vault refuses.
 */
export async function listDeleted(
    query?: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<ListDeletedResponsePayload>> {
    return sendAuthedNativeMessage<ListDeletedResponsePayload>(
        'list_deleted',
        { query },
        host
    );
}

export interface RestoreTrashedResponsePayload {
    item_id: string;
    restored: boolean;
}

/**
 * Revive one trashed item (EXT-1P-067). The native side clears the Trash
 * marker and emits a higher-lamport restore op, so the item comes back on
 * every device. Gesture-gated like set_favorite — restoring is a write.
 * A second restore of the same id fails with `not_in_trash`.
 */
export async function restoreTrashed(
    itemId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<RestoreTrashedResponsePayload>> {
    return sendAuthedNativeMessage<RestoreTrashedResponsePayload>(
        'restore_trashed',
        { item_id: itemId, user_gesture: true },
        host
    );
}

export interface PurgeTrashedResponsePayload {
    item_id: string;
    purged: boolean;
}

/**
 * Permanently delete one trashed item. The native side removes the row, its
 * attachments and the retained ciphertext, and emits a hard tombstone so an
 * offline old version cannot revive it — this is irreversible, which is why
 * the popup confirms first and the host still gesture-gates the call.
 */
export async function purgeTrashed(
    itemId: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<PurgeTrashedResponsePayload>> {
    return sendAuthedNativeMessage<PurgeTrashedResponsePayload>(
        'purge_trashed',
        { item_id: itemId, user_gesture: true },
        host
    );
}

// ============ Vault write path (bridge protocol v4) ============

/**
 * Look up existing password items for this host+username so the save bar can
 * offer "update" instead of piling up duplicates. Metadata only — no secrets.
 */
export async function findForSave(
    origin: string,
    username?: string,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<FindForSaveResponsePayload>> {
    return sendAuthedNativeMessage<FindForSaveResponsePayload>(
        'find_for_save',
        {
            origin,
            username
        },
        host
    );
}

/**
 * Save (create) or update a login with a password captured from a submitted
 * form. Must ride an explicit user click on the save bar — the host refuses
 * silent writes (`user_gesture_required`).
 */
export async function saveCredential(
    request: SaveCredentialRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<SaveCredentialResponsePayload>> {
    return sendAuthedNativeMessage<SaveCredentialResponsePayload>('save_credential', request, host);
}

/**
 * Edit one existing item (EXT-1P-051). Every block is optional — absent
 * means untouched. Must ride an explicit Save click (`user_gesture`).
 */
export async function updateItem(
    request: UpdateItemRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<UpdateItemResponsePayload>> {
    return sendAuthedNativeMessage<UpdateItemResponsePayload>('update_item', request, host);
}

/**
 * Create one new vault item via the bridge (EXT-1P-052, protocol v10).
 * Vault write — popup-only surface, requires authenticated session plus a
 * desktop approval the host raises on its own.
 */
export async function createItem(
    request: CreateItemRequest,
    host = defaultNativeHost()
): Promise<NativeBridgeResponse<CreateItemResponsePayload>> {
    return sendAuthedNativeMessage<CreateItemResponsePayload>('create_item', request, host);
}
