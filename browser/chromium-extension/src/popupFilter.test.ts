import {
    KIND_FILTERS,
    KIND_LABELS,
    collectTags,
    countByFacts,
    isWeakMatch,
    matchesFilter,
    matchesTag,
    normalizeKind,
    rowVisible,
    type RowFacts
} from './popupFilter.js';

describe('normalizeKind', () => {
    it('maps known credential types', () => {
        expect(normalizeKind('password')).toBe('password');
        expect(normalizeKind('totp')).toBe('totp');
        expect(normalizeKind('bank_card')).toBe('bank_card');
    });

    it('maps the sync wire\'s PascalCase enum names (SnapshotMeta.credential_type)', () => {
        expect(normalizeKind('TwoFactor')).toBe('totp');
        expect(normalizeKind('BankCard')).toBe('bank_card');
        expect(normalizeKind('SecureNote')).toBe('secure_note');
        expect(normalizeKind('Identity')).toBe('identity');
        expect(normalizeKind('SshKey')).toBe('ssh_key');
        expect(normalizeKind('ApiKey')).toBe('api_key');
        expect(normalizeKind('Password')).toBe('password');
    });

    it('is case-insensitive and tolerant of variants', () => {
        expect(normalizeKind('BANK_CARD')).toBe('bank_card');
        expect(normalizeKind('HotpToken')).toBe('totp');
        expect(normalizeKind('CreditCard')).toBe('bank_card');
        expect(normalizeKind('ssh')).toBe('ssh_key');
        expect(normalizeKind('api_token')).toBe('api_key');
    });

    it('lands unknown or empty kinds in the other bucket, not Logins', () => {
        expect(normalizeKind('credential')).toBe('other');
        expect(normalizeKind('Certificate')).toBe('other');
        expect(normalizeKind('CryptoWallet')).toBe('other');
        expect(normalizeKind('')).toBe('other');
        expect(normalizeKind(null)).toBe('other');
        expect(normalizeKind(undefined)).toBe('other');
    });
});

describe('matchesFilter', () => {
    const rows: RowFacts[] = [
        { kind: 'password' },
        { kind: 'totp' },
        { kind: 'bank_card' },
        { kind: 'weird' },
        { kind: 'totp', favorite: true }
    ];

    it('keeps everything under the all filter', () => {
        expect(rows.filter((r) => matchesFilter(r, 'all'))).toHaveLength(5);
    });

    it('selects one kind bucket per concrete filter', () => {
        expect(rows.filter((r) => matchesFilter(r, 'password'))).toEqual([{ kind: 'password' }]);
        expect(rows.filter((r) => matchesFilter(r, 'totp'))).toEqual([{ kind: 'totp' }, { kind: 'totp', favorite: true }]);
        expect(rows.filter((r) => matchesFilter(r, 'bank_card'))).toEqual([{ kind: 'bank_card' }]);
        expect(rows.filter((r) => matchesFilter(r, 'other'))).toEqual([{ kind: 'weird' }]);
    });

    it('selects only favorites regardless of kind', () => {
        expect(rows.filter((r) => matchesFilter(r, 'favorite'))).toEqual([{ kind: 'totp', favorite: true }]);
    });

    it('treats missing favorite flag as not favorite', () => {
        expect(matchesFilter({ kind: 'password', favorite: false }, 'favorite')).toBe(false);
        expect(matchesFilter({}, 'favorite')).toBe(false);
    });
});

describe('countByFacts', () => {
    it('counts each bucket plus favorites with the all total', () => {
        expect(countByFacts([
            { kind: 'password', favorite: true },
            { kind: 'totp' },
            { kind: 'TwoFactor', favorite: true },
            { kind: 'BankCard' },
            { kind: 'SecureNote' },
            { kind: 'Identity' },
            { kind: 'SshKey' },
            { kind: 'ApiKey' },
            { kind: 'GameAccount' }
        ])).toEqual({
            all: 9,
            favorite: 2,
            password: 1,
            totp: 2,
            bank_card: 1,
            secure_note: 1,
            identity: 1,
            ssh_key: 1,
            api_key: 1,
            documents: 0,
            other: 1
        });
    });

    it('returns zeros for an empty list', () => {
        expect(countByFacts([])).toEqual({
            all: 0,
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
        });
    });

    it('counts the device-local documents bucket alongside kinds (EXT-1P-048)', () => {
        expect(countByFacts([
            { kind: 'secure_note', hasAttachments: true },
            { kind: 'password', hasAttachments: true },
            { kind: 'identity' }
        ])).toEqual({
            all: 3,
            favorite: 0,
            password: 1,
            totp: 0,
            bank_card: 0,
            secure_note: 1,
            identity: 1,
            ssh_key: 0,
            api_key: 0,
            documents: 2,
            other: 0
        });
    });
});

describe('documents filter (EXT-1P-048)', () => {
    const rows: RowFacts[] = [
        { kind: 'secure_note', hasAttachments: true },
        { kind: 'password' },
        { kind: 'api_key', hasAttachments: true },
        { hasAttachments: false }
    ];

    it('selects only rows carrying an attachment, regardless of kind', () => {
        expect(rows.filter((r) => matchesFilter(r, 'documents'))).toEqual([
            { kind: 'secure_note', hasAttachments: true },
            { kind: 'api_key', hasAttachments: true }
        ]);
    });

    it('is orthogonal to the kind buckets — a carrier keeps its own kind', () => {
        expect(matchesFilter(rows[0], 'secure_note')).toBe(true);
        expect(matchesFilter(rows[0], 'documents')).toBe(true);
        expect(matchesFilter({ kind: 'password' }, 'documents')).toBe(false);
        expect(matchesFilter({}, 'documents')).toBe(false);
    });

    it('ANDs with text search in rowVisible', () => {
        expect(rowVisible({ kind: 'note', hasAttachments: true }, 'contract draft', 'documents', 'contract')).toBe(true);
        expect(rowVisible({ kind: 'note', hasAttachments: true }, 'contract draft', 'documents', 'other')).toBe(false);
        expect(rowVisible({ kind: 'note' }, 'contract draft', 'documents', 'contract')).toBe(false);
    });
});

describe('rowVisible', () => {
    it('combines category and text with AND semantics', () => {
        expect(rowVisible({ kind: 'totp' }, 'GitHub auth', 'totp', 'git')).toBe(true);
        expect(rowVisible({ kind: 'totp' }, 'GitHub auth', 'password', 'git')).toBe(false);
        expect(rowVisible({ kind: 'totp' }, 'GitHub auth', 'all', 'nomatch')).toBe(false);
    });

    it('layers the favorite filter over text search', () => {
        expect(rowVisible({ kind: 'totp', favorite: true }, 'GitHub', 'favorite', '')).toBe(true);
        expect(rowVisible({ kind: 'totp', favorite: true }, 'GitHub', 'favorite', 'mail')).toBe(false);
        expect(rowVisible({ kind: 'password' }, 'GitHub', 'favorite', '')).toBe(false);
    });

    it('matches text case-insensitively and trims the query', () => {
        expect(rowVisible({ kind: 'password' }, 'GitHub', 'all', '  GIT ')).toBe(true);
    });

    it('treats an empty query as pass-through for the text half', () => {
        expect(rowVisible({ kind: 'bank_card' }, '', 'bank_card', '')).toBe(true);
    });
});

describe('collectTags (Tags nav face)', () => {
    it('sorts distinct tags alphabetically and skips empty ones', () => {
        expect(collectTags([
            { tags: ['ops', 'sre', ''] },
            { tags: ['sre', 'web'] },
            { tags: ['ops'] },
            {}
        ])).toEqual(['ops', 'sre', 'web']);
    });

    it('yields an empty bar for a tag-less vault', () => {
        expect(collectTags([{ kind: 'password' }, { tags: [] }, {}])).toEqual([]);
    });
});

describe('matchesTag (tag navigation)', () => {
    it('passes everything when no tag is chosen', () => {
        expect(matchesTag({ tags: ['work'] }, null)).toBe(true);
        expect(matchesTag({}, null)).toBe(true);
    });

    it('matches only rows carrying the chosen tag', () => {
        expect(matchesTag({ tags: ['work', 'ops'] }, 'ops')).toBe(true);
        expect(matchesTag({ tags: ['work'] }, 'ops')).toBe(false);
        expect(matchesTag({}, 'ops')).toBe(false);
    });

    it('ANDs with the category and text halves in rowVisible', () => {
        const facts = { kind: 'password', tags: ['work'] };
        expect(rowVisible(facts, 'GitHub', 'all', '', 'work')).toBe(true);
        // right tag, wrong category
        expect(rowVisible(facts, 'GitHub', 'totp', '', 'work')).toBe(false);
        // right category, wrong tag
        expect(rowVisible(facts, 'GitHub', 'all', '', 'personal')).toBe(false);
        // tag AND text both pass
        expect(rowVisible(facts, 'GitHub admin', 'all', 'admin', 'work')).toBe(true);
        expect(rowVisible(facts, 'GitHub admin', 'all', 'mail', 'work')).toBe(false);
    });
});

describe('KIND_FILTERS', () => {
    it('lists the category rail in 1P-shape display order', () => {
        expect(KIND_FILTERS).toEqual([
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
        ]);
    });

    it('labels every filter on the rail, Documents included', () => {
        for (const filter of KIND_FILTERS) {
            expect(KIND_LABELS[filter]).toBeTruthy();
        }
        expect(KIND_LABELS.documents).toBe('Documents');
    });
});

describe('isWeakMatch', () => {
    it('fades TLD+1 and containment matches but not subdomain or exact', () => {
        expect(isWeakMatch(100)).toBe(false); // exact host
        expect(isWeakMatch(90)).toBe(false); // subdomain
        expect(isWeakMatch(80)).toBe(true); // URL containment (legacy fallback)
        expect(isWeakMatch(60)).toBe(true); // TLD+1 only
    });

    it('treats a missing strength as strong so old hosts regress nothing', () => {
        expect(isWeakMatch(undefined)).toBe(false);
    });
});
