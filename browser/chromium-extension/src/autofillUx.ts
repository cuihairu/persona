/**
 * Autofill UX helpers (pure — unit-testable without DOM or chrome APIs).
 *
 * TOTP polish pieces: stale-code detection (a code about to roll over may
 * expire before the user submits), fill/copy notices carrying the remaining
 * window, and candidate disambiguation shared by the password/TOTP paths.
 */

export interface AutofillCandidate {
    item_id: string;
    match_strength: number;
    credential_type?: string;
}

/** A code with ≤ this many seconds left is treated as about to expire. */
export const TOTP_STALE_THRESHOLD_SECONDS = 3;

/** Wait out the rest of the window (plus 1s slack) before refetching a code. */
export function freshTotpWaitMs(remainingSeconds: number): number {
    return (Math.max(0, remainingSeconds) + 1) * 1000;
}

/** True when the code may expire before submission — wait and refetch once. */
export function shouldWaitForFreshTotp(remainingSeconds: number | undefined): boolean {
    return (
        typeof remainingSeconds === 'number' &&
        Number.isFinite(remainingSeconds) &&
        remainingSeconds >= 0 &&
        remainingSeconds <= TOTP_STALE_THRESHOLD_SECONDS
    );
}

export function totpFilledNotice(remainingSeconds: number | undefined): string {
    if (typeof remainingSeconds === 'number' && remainingSeconds > 0) {
        return `2FA code filled (expires in ${remainingSeconds}s)`;
    }
    return '2FA code filled';
}

export function totpCopiedNotice(
    remainingSeconds: number | undefined,
    fallback = false
): string {
    const base = fallback ? '2FA code copied (fallback)' : '2FA code copied';
    if (typeof remainingSeconds === 'number' && remainingSeconds > 0) {
        return `${base} (expires in ${remainingSeconds}s)`;
    }
    return base;
}

/**
 * Pick the single auto-fill candidate for a mode: filter by type and minimum
 * match strength, prefer the per-origin remembered default, otherwise the
 * unique strongest match. Returns `ambiguous` so callers can surface a picker
 * instead of silently doing nothing when several candidates tie.
 */
export function pickSuggestion<T extends AutofillCandidate>(
    items: T[],
    mode: 'password' | 'totp',
    minStrength: number,
    defaultItemId: string | null | undefined
): { picked: T | null; ambiguous: boolean } {
    const filtered = items
        .filter((s) => (s.credential_type ?? 'password') === mode)
        .filter((s) => (typeof s.match_strength === 'number' ? s.match_strength : 0) >= minStrength)
        .sort((a, b) => b.match_strength - a.match_strength);

    if (filtered.length === 0) return { picked: null, ambiguous: false };
    if (filtered.length === 1) return { picked: filtered[0], ambiguous: false };

    if (defaultItemId) {
        const wanted = filtered.find((s) => s.item_id === defaultItemId) ?? null;
        return { picked: wanted, ambiguous: wanted === null };
    }
    return { picked: null, ambiguous: true };
}

/** fill_suggested shortcut pick: the strongest password-typed candidate
 * for the current page, no disambiguation step (the keystroke wants a
 * fill, not a menu). Undefined strengths count as strong — the same
 * convention as the weak-match dimming. Rows without a password face
 * (pure TOTP/card) are not shortcut-fillable; callers notify instead. */
export function pickBestForShortcut<T extends AutofillCandidate>(items: T[]): T | null {
    const candidates = items.filter((s) => (s.credential_type ?? 'password') === 'password');
    if (candidates.length === 0) return null;
    return [...candidates].sort((a, b) => (b.match_strength ?? 0) - (a.match_strength ?? 0))[0];
}

/**
 * Per-row meta line for the popup. Optional fields come from the bridge
 * (protocol v7+): `identity` labels which identity owns the entry, so users
 * can tell two same-host entries apart. Protocol v9 adds `url` — its host
 * is shown so rows carry the domain like 1Password. Missing fields keep
 * the old line.
 */
export function suggestionMetaLine(
    item: {
        credential_type?: string;
        match_strength?: number;
        username_hint?: string | null;
        identity?: string | null;
        url?: string | null;
    }
): string {
    const kind = (item.credential_type ?? 'password').toUpperCase().replace(/_/g, ' ');
    const parts = [`${kind} • match ${item.match_strength ?? '?'}`];
    if (item.username_hint) parts.push(item.username_hint);
    const host = hostFromUrl(item.url);
    if (host) parts.push(host);
    if (item.identity) parts.push(item.identity);
    return parts.join(' • ');
}

/** Host of a stored URL, null when unparseable or absent. */
export function hostFromUrl(url: string | null | undefined): string | null {
    if (!url) return null;
    try {
        return new URL(url).host || null;
    } catch {
        return null;
    }
}

/** One-line context hint for the popup header; null when there is none. */
export function contextHintLine(
    ctx: { identity?: string; score?: number; reason?: string } | null | undefined
): string | null {
    if (!ctx?.identity) return null;
    const score =
        typeof ctx.score === 'number' && Number.isFinite(ctx.score)
            ? ctx.score.toFixed(2)
            : '?';
    return `Context suggests ${ctx.identity} (score ${score})`;
}
