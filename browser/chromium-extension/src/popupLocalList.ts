// Pure decisions for the popup's local vault list face (bridge protocol
// v11, EXT-1P-055): status-line wording, empty-state text, row subtitle,
// kind/tag bar facts. The DOM wiring in popup.ts stays thin — same split
// as the cloud face (popupFilter / popupWatchtower).

import type { CloudListItem } from './cloudSync.js';
import type { ListItem } from './nativeBridge.js';

export interface LocalRowFacts {
    kind: string;
    favorite: boolean;
    tags: string[];
    hasAttachments: boolean;
}

/** Facts for the kind/tag bars from local rows. Tags ride the v11 listing
 * (EXT-1P-059); a bridge that predates the field omits them, so the bar
 * stays empty rather than inventing entries. */
export function localRowFacts(
    items: ListItem[],
    hasAttachments?: (item: ListItem) => boolean
): LocalRowFacts[] {
    return items.map((item) => ({
        kind: item.credential_type,
        favorite: item.is_favorite,
        tags: item.tags ?? [],
        hasAttachments: hasAttachments ? hasAttachments(item) : false
    }));
}

/** Bridges a local list row into the cloud item shape so the local face
 * reuses the cloud render/filter stack (kind/tag/search bars and the
 * detail pane) without a parallel code path. Only conflict copies and
 * decryption errors stay cloud-only — local rows have neither. */
export function localRowToCloudItem(row: ListItem): CloudListItem {
    return {
        item_id: row.item_id,
        kind: row.credential_type,
        deleted: false,
        lamport: 0,
        device_id: 'local',
        conflict_count: 0,
        meta: {
            identity_id: '',
            name: row.name,
            credential_type: row.credential_type,
            security_level: '',
            url: row.url ?? null,
            username: row.username_hint ?? null,
            tags: row.tags ?? [],
            is_favorite: row.is_favorite,
            is_active: true
        }
    };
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
