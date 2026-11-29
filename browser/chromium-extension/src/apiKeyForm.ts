/**
 * API-key form shaping (EXT-1P-052, parity 5.4 api_key slice): create and
 * edit share this module, mirroring identityForm. Pure logic — no DOM,
 * no chrome.*.
 *
 * The payload rides the externally-tagged ApiKey variant on both paths.
 * The key value shows in the detail face (copy is the api key's use), so
 * the edit prefill is complete — blank means clear, no native keep-merge.
 * expires_at travels as an RFC3339 string on the wire; the form uses a
 * date input (YYYY-MM-DD ↔ midnight-UTC RFC3339).
 */

export interface ApiKeyFields {
    apiKey: string;
    apiSecret: string;
    token: string;
    /** Comma-separated free text in the form; split/trimmed for the wire. */
    permissions: string;
    /** Date input value YYYY-MM-DD ('' = no expiry). */
    expiresAt: string;
}

/** The stored values an edit pane was prefilled with. `expiresAt` is the
 * form-domain date text; `expiresWire` keeps the stored wire value so the
 * diff compares like with like (an untouched date must not count as a
 * change just because the form rewrites it at midnight UTC). */
export interface ApiKeyEditPrefill extends Omit<ApiKeyFields, 'expiresAt'> {
    title: string;
    expiresAt: string;
    expiresWire: string;
}

export interface ApiKeyCreateRequest {
    user_gesture: true;
    title: string;
    data: Record<string, unknown>;
}

export type ApiKeyCreateShaped =
    | { ok: true; request: ApiKeyCreateRequest }
    | { ok: false; error: string };

export type ApiKeyEditShaped =
    | {
          ok: true;
          /** false when nothing changed — the caller skips the request. */
          changed: boolean;
          /** Present ⇒ send the title block. */
          title?: string;
          /** Present ⇒ send the full ApiKey data block. */
          data?: Record<string, unknown>;
      }
    | { ok: false; error: string };

/** Comma-separated text → trimmed, de-duped-empty permission list. */
export function parsePermissions(text: string): string[] {
    return text
        .split(',')
        .map((p) => p.trim())
        .filter((p) => p !== '');
}

/** Date input value → midnight-UTC RFC3339 ('' → null). An unparseable
 * non-empty value keeps the raw text (the native side rejects it, and the
 * error surfaces in the pane instead of being swallowed here). */
export function toExpiresAt(v: string): string | null {
    const t = v.trim();
    if (t === '') return null;
    return /^\d{4}-\d{2}-\d{2}$/.test(t) ? `${t}T00:00:00Z` : t;
}

/** RFC3339 wire value → date input value ('' when absent/unparseable). */
export function fromExpiresAt(v: string | undefined): string {
    if (!v) return '';
    return /^\d{4}-\d{2}-\d{2}/.test(v) ? v.slice(0, 10) : '';
}

/** Externally-tagged ApiKey payload — the wire shape for both faces. */
export function apiKeyData(f: ApiKeyFields): Record<string, unknown> {
    const opt = (v: string) => (v.trim() === '' ? null : v.trim());
    return {
        ApiKey: {
            api_key: f.apiKey.trim(),
            api_secret: opt(f.apiSecret),
            token: opt(f.token),
            permissions: parsePermissions(f.permissions),
            expires_at: toExpiresAt(f.expiresAt)
        }
    };
}

/** Shape a create: the title trims and is required; a blank key is
 * allowed through (the native side has no key-required rule for creates,
 * same as 1Password's draft items) but an empty key is useless — require
 * it, the one field the kind exists for. */
export function buildApiKeyCreateRequest(
    title: string,
    fields: ApiKeyFields
): ApiKeyCreateShaped {
    const trimmed = title.trim();
    if (!trimmed) {
        return { ok: false, error: 'Name is required' };
    }
    if (fields.apiKey.trim() === '') {
        return { ok: false, error: 'API key is required' };
    }
    return {
        ok: true,
        request: { user_gesture: true, title: trimmed, data: apiKeyData(fields) }
    };
}

/**
 * Shape an edit as a diff against the prefill: only changed blocks ride
 * the request. A changed record field sends the full data block.
 */
export function buildApiKeyEditRequest(
    prefill: ApiKeyEditPrefill,
    title: string,
    fields: ApiKeyFields
): ApiKeyEditShaped {
    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
        return { ok: false, error: 'Name is required' };
    }
    const v = {
        apiKey: fields.apiKey.trim(),
        apiSecret: fields.apiSecret.trim(),
        token: fields.token.trim(),
        permissions: parsePermissions(fields.permissions),
        expiresWire: toExpiresAt(fields.expiresAt)
    };
    const titleChanged = trimmedTitle !== prefill.title;
    // both sides normalized (permissions through the same parser, expiry
    // to '' = absent), so an untouched field never diffs
    const dataChanged =
        v.apiKey !== prefill.apiKey ||
        v.apiSecret !== prefill.apiSecret ||
        v.token !== prefill.token ||
        JSON.stringify(v.permissions) !==
            JSON.stringify(parsePermissions(prefill.permissions)) ||
        (v.expiresWire ?? '') !== prefill.expiresWire;
    if (!titleChanged && !dataChanged) {
        return { ok: true, changed: false };
    }
    return {
        ok: true,
        changed: true,
        ...(titleChanged ? { title: trimmedTitle } : {}),
        ...(dataChanged ? { data: apiKeyData(fields) } : {})
    };
}

/** Detail face → form prefill (native wire names → form fields). */
export function apiKeyPrefill(d: {
    api_key: string;
    api_secret?: string;
    token?: string;
    permissions?: string[];
    expires_at?: string;
}): ApiKeyEditPrefill {
    return {
        title: '',
        apiKey: d.api_key ?? '',
        apiSecret: d.api_secret ?? '',
        token: d.token ?? '',
        permissions: (d.permissions ?? []).join(', '),
        expiresAt: fromExpiresAt(d.expires_at),
        expiresWire: d.expires_at ?? ''
    };
}
