/**
 * Popup "New login item" form model (EXT-1P-034, 1Password-style "+ New
 * Item"). Pure logic — DOM wiring lives in popup.ts.
 *
 * The create path reuses the existing `save_credential` protocol command
 * (bridge save.rs create branch): the host patches url/username onto the
 * freshly created item and refuses non-http(s) origins, so the popup-side
 * contract mirrors those gates locally to fail fast with a clear message.
 */

export interface NewItemFields {
    name: string;
    username: string;
    password: string;
}

export type NewItemRequest =
    | { ok: true; request: { origin: string; user_gesture: true; username?: string; password: string; name_hint?: string } }
    | { ok: false; error: string };

/** Origin of a tab URL for save_credential: http(s) only, else null. */
export function extractOrigin(url: string | null | undefined): string | null {
    if (!url) return null;
    try {
        const parsed = new URL(url);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
        return parsed.origin;
    } catch {
        return null;
    }
}

/**
 * Validate the form and shape the save_credential request. Mirrors the
 * native gates: non-empty password (the host refuses empty), an http(s)
 * origin (the host parses origin → host and rejects the rest), optional
 * username/name (absent fields stay absent — the native name falls back
 * to the origin host).
 */
export function buildNewItemRequest(fields: NewItemFields, origin: string | null): NewItemRequest {
    const password = fields.password;
    if (!password) return { ok: false, error: 'Password is required.' };
    if (!origin) return { ok: false, error: 'Open a normal http(s) page first — the item is saved for that site.' };
    const username = fields.username.trim();
    const name = fields.name.trim();
    return {
        ok: true,
        request: {
            origin,
            user_gesture: true,
            ...(username ? { username } : {}),
            password,
            ...(name ? { name_hint: name } : {}),
        },
    };
}
