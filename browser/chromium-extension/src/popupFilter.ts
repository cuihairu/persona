// Vault list category filter: pure logic, no DOM. The kind string stored on
// each row (`data-kind`) mirrors SnapshotMeta.credential_type — the sync
// wire carries the PascalCase enum names (TwoFactor, BankCard, SshKey, …) —
// with the row builder's fallback (item.kind). Unknown kinds land in the
// `other` bucket, NOT Logins: counting every unrecognized kind as a login
// both inflates that bucket and hides the rows from an honest one (the
// TwoFactor→Logins bug that motivated the exact-name mapping). The
// favorites filter reads a separate `favorite` fact
// (SnapshotMeta.is_favorite) — suggestions carry no such field, so favorite
// display is vault-list only.

export type KindFilter =
    | 'all'
    | 'favorite'
    | 'password'
    | 'totp'
    | 'bank_card'
    | 'secure_note'
    | 'identity'
    | 'ssh_key'
    | 'api_key'
    | 'documents'
    | 'other';

/** Sidebar buckets in display order (1P category rail minus the faces
 * persona doesn't serve yet: Trash, Passkeys — see parity 3.x). */
export const KIND_FILTERS: readonly KindFilter[] = [
    'all',
    'favorite',
    'password',
    'totp',
    'bank_card',
    'secure_note',
    'identity',
    'ssh_key',
    'api_key',
    'documents',
    'other'
];

export type KindBucket = Exclude<KindFilter, 'all' | 'favorite' | 'documents'>;

/** Rail chip labels, keyed like KIND_FILTERS. Lives here (not popup.ts) so
 * the rail's full shape — order and wording — has one testable home. */
export const KIND_LABELS: Record<KindFilter, string> = {
    all: 'All items',
    favorite: 'Favorites',
    password: 'Logins',
    totp: '2FA',
    bank_card: 'Credit cards',
    secure_note: 'Secure notes',
    identity: 'Identities',
    ssh_key: 'SSH keys',
    api_key: 'API keys',
    documents: 'Documents',
    other: 'Other'
};

export interface RowFacts {
    kind?: string | null;
    favorite?: boolean;
    /** SnapshotMeta.tags — the 1P Tags nav face filters on this (EXT-1P-027) */
    tags?: string[];
    /** Device-local Documents bucket (EXT-1P-048): the item carries at
     * least one attachment on this device. Deliberately NOT a sync fact —
     * attachment blobs do not ride the oplog in v1, so the snapshot must
     * not claim them; the set comes from list_attachment_items. */
    hasAttachments?: boolean;
}

/** Sidebar bucket for a credential_type string. Tolerates the sync wire's
 * PascalCase enum names and the older lowercase forms alike; separators are
 * stripped so "bank_card"/"BankCard" match the same bucket. */
export function normalizeKind(raw: string | null | undefined): KindBucket {
    const kind = (raw ?? '').toLowerCase().replace(/[_\s-]/g, '');
    if (kind === 'twofactor' || kind.includes('totp') || kind.includes('otp')) return 'totp';
    if (kind.includes('card')) return 'bank_card';
    if (kind === 'securenote' || kind.includes('note')) return 'secure_note';
    if (kind === 'identity') return 'identity';
    if (kind === 'sshkey' || kind === 'ssh') return 'ssh_key';
    if (kind === 'apikey' || kind.includes('token')) return 'api_key';
    if (kind === 'password' || kind === 'login') return 'password';
    return 'other';
}

export function matchesFilter(facts: RowFacts, filter: KindFilter): boolean {
    if (filter === 'all') return true;
    if (filter === 'favorite') return facts.favorite === true;
    if (filter === 'documents') return facts.hasAttachments === true;
    return normalizeKind(facts.kind) === filter;
}

/** Distinct tags across the visible vault, alphabetical. Tag-less rows
 * contribute nothing; empty vaults yield an empty bar. */
export function collectTags(rows: RowFacts[]): string[] {
    const seen = new Set<string>();
    for (const row of rows) {
        for (const tag of row.tags ?? []) {
            if (tag) seen.add(tag);
        }
    }
    return [...seen].sort((a, b) => a.localeCompare(b));
}

/** Tag navigation: null selects every row (no tag chosen); a tag matches
 * only rows carrying it. ANDed with the category filter by rowVisible. */
export function matchesTag(facts: RowFacts, activeTag: string | null): boolean {
    if (activeTag === null) return true;
    return (facts.tags ?? []).includes(activeTag);
}

export function countByFacts(rows: RowFacts[]): Record<KindFilter, number> {
    const counts: Record<KindFilter, number> = {
        all: rows.length,
        favorite: 0,
        password: 0,
        totp: 0,
        bank_card: 0,
        secure_note: 0,
        identity: 0,
        ssh_key: 0,
        api_key: 0,
        documents: 0,
        other: 0
    };
    for (const facts of rows) {
        if (facts.favorite === true) counts.favorite += 1;
        if (facts.hasAttachments === true) counts.documents += 1;
        counts[normalizeKind(facts.kind)] += 1;
    }
    return counts;
}

/** Combined visibility predicate: category filter AND tag navigation AND
 * free-text search (AND semantics). activeTag is optional so existing
 * callers (and tests) keep their old behavior. */
export function rowVisible(
    facts: RowFacts,
    rowText: string,
    filter: KindFilter,
    query: string,
    activeTag: string | null = null
): boolean {
    const q = query.trim().toLowerCase();
    const textOk = !q || rowText.toLowerCase().includes(q);
    return matchesFilter(facts, filter) && matchesTag(facts, activeTag) && textOk;
}

/** 1Password-style weak-hit fading: suggestion rows whose site match is
 * looser than a subdomain/exact match (TLD+1 or URL-containment only —
 * below 90 on the native compute_match_strength scale) render dimmed but
 * stay clickable. Rows without a strength (older hosts) count as strong
 * so nothing regresses. */
export const WEAK_MATCH_THRESHOLD = 90;

export function isWeakMatch(matchStrength: number | undefined): boolean {
    return typeof matchStrength === 'number' && matchStrength < WEAK_MATCH_THRESHOLD;
}
