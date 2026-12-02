// Pure decisions for the popup's local vault list face (bridge protocol
// v11, EXT-1P-055): status-line wording, empty-state text, row subtitle,
// kind/tag bar facts. The DOM wiring in popup.ts stays thin — same split
// as the cloud face (popupFilter / popupWatchtower).

import type { ListItem } from './nativeBridge.js';

export interface LocalRowFacts {
    kind: string;
    favorite: boolean;
    tags: string[];
    hasAttachments: boolean;
}

/** Facts for the kind/tag bars from local rows. The v11 listing carries no
 * tag metadata, so tags filter as empty until a face carries them. */
export function localRowFacts(
    items: ListItem[],
    hasAttachments?: (item: ListItem) => boolean
): LocalRowFacts[] {
    return items.map((item) => ({
        kind: item.credential_type,
        favorite: item.is_favorite,
        tags: [],
        hasAttachments: hasAttachments ? hasAttachments(item) : false
    }));
}

/** Row subtitle: kind + optional username hint, same separator as the
 * cloud face. Blank hints are omitted (the host trims upstream, but this
 * stays defensive). */
export function localRowSubtitle(row: ListItem): string {
    const bits = [row.credential_type];
    if (row.username_hint?.trim()) bits.push(row.username_hint);
    return bits.join(' • ');
}

/** Empty-state text for a failed local list: locked and pairing get CTA
 * wording; anything else reports the error verbatim (honesty over polish). */
export function localFaceErrorText(error: string | undefined): string {
    const reason = error ?? 'bridge unavailable';
    if (reason.startsWith('locked')) return 'Vault is locked — unlock it to see your items.';
    if (reason === 'pairing_required') return 'Pair with the desktop app to see your vault.';
    return `Local list failed – ${reason}`;
}

/** Status line for a served list: honest local-data label, never posed as
 * synced; truncation is stated, not hidden. */
export function localFaceStatus(total: number, truncated: boolean): string {
    return `Local vault • ${total} items${truncated ? ' • first 500 shown' : ''}`;
}
