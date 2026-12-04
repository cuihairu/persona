import {
    localFaceErrorText,
    localFaceStatus,
    localRowFacts,
    localRowSubtitle,
    localRowToCloudItem,
    localSearchDue,
    localSearchStart,
    localSearchStale,
    localSearchTarget,
    newLocalSearchState,
    type LocalRowFacts
} from './popupLocalList';
import { collectTags, matchesTag, rowVisible } from './popupFilter';
import type { ListItem } from './nativeBridge';

function row(overrides: Partial<ListItem>): ListItem {
    return {
        item_id: 'id-1',
        name: 'Example Login',
        credential_type: 'password',
        is_favorite: false,
        has_totp: false,
        updated_at: '2026-12-02T04:00:00Z',
        ...overrides
    };
}

describe('localRowFacts', () => {
    it('maps kind/favorite and carries the row tags (EXT-1P-059)', () => {
        const facts = localRowFacts([
            row({ credential_type: 'bank_card', is_favorite: true, tags: ['ops', 'sre'] }),
            row({}),
            row({ tags: undefined })
        ]);
        expect(facts).toEqual([
            { kind: 'bank_card', favorite: true, tags: ['ops', 'sre'], hasAttachments: false },
            { kind: 'password', favorite: false, tags: [], hasAttachments: false },
            { kind: 'password', favorite: false, tags: [], hasAttachments: false }
        ] satisfies LocalRowFacts[]);
    });

    it('combines kind, favorite, tag and search filters as the popup applies them', () => {
        // A real local vault face: tag-less rows, tagged rows, a favorite
        const facts = localRowFacts([
            row({ item_id: 'a', name: 'Portal', tags: ['work'] }),
            row({ item_id: 'b', name: 'Mail', credential_type: 'totp', is_favorite: true, tags: ['sre'] }),
            row({ item_id: 'c', name: 'Games' })
        ]);

        // tag navigation: only rows carrying 'sre' remain
        expect(facts.filter((f) => matchesTag(f, 'sre')).map((f) => f.kind)).toEqual(['totp']);
        // kind + favorite + tag combined on the same row (AND semantics)
        expect(rowVisible(facts[1], 'Mail', 'totp', '', 'work')).toBe(false);
        expect(rowVisible(facts[1], 'Mail', 'totp', '', 'sre')).toBe(true);
        expect(rowVisible(facts[1], 'Mail', 'password', '', 'sre')).toBe(false);
        // the search axis is independent of tags
        expect(rowVisible(facts[0], 'Portal', 'all', 'port', 'work')).toBe(true);
        expect(rowVisible(facts[0], 'Portal', 'all', 'zzz', null)).toBe(false);
        // the tag bar shows the real distinct tags across visible rows
        expect(collectTags(facts)).toEqual(['sre', 'work']);
    });

    it('uses the attachment predicate when given', () => {
        const target = row({ item_id: 'has-files' });
        const facts = localRowFacts(
            [target, row({ item_id: 'plain' })],
            (item) => item.item_id === 'has-files'
        );
        expect(facts[0].hasAttachments).toBe(true);
        expect(facts[1].hasAttachments).toBe(false);
    });
});

describe('localRowToCloudItem', () => {
    it('maps a local row into the cloud item shape with real tags', () => {
        const item = localRowToCloudItem(
            row({ name: 'Portal', url: 'https://a.example', username_hint: 'u@x', tags: ['work'], is_favorite: true })
        );
        expect(item.kind).toBe('password');
        expect(item.device_id).toBe('local');
        expect(item.conflict_count).toBe(0);
        expect(item.meta).toEqual({
            identity_id: '',
            name: 'Portal',
            credential_type: 'password',
            security_level: '',
            url: 'https://a.example',
            username: 'u@x',
            tags: ['work'],
            is_favorite: true,
            is_active: true
        });
    });

    it('falls back to empty tags when the bridge omits them', () => {
        expect(localRowToCloudItem(row({})).meta?.tags).toEqual([]);
    });
});

describe('localRowSubtitle', () => {
    it('joins kind and username hint', () => {
        expect(localRowSubtitle(row({ credential_type: 'password', username_hint: 'bob@x.io' }))).toBe(
            'password • bob@x.io'
        );
    });

    it('omits the hint when absent or blank', () => {
        expect(localRowSubtitle(row({ username_hint: undefined }))).toBe('password');
        expect(localRowSubtitle(row({ username_hint: '   ' }))).toBe('password');
    });
});

describe('localFaceErrorText', () => {
    it('routes locked errors to unlock CTA wording (any locked: prefix)', () => {
        expect(localFaceErrorText('locked: master password required')).toBe(
            'Vault is locked — unlock it to see your items.'
        );
    });

    it('routes pairing_required to pair CTA wording', () => {
        expect(localFaceErrorText('pairing_required')).toBe(
            'Pair with the desktop app to see your vault.'
        );
    });

    it('reports other errors verbatim, and a missing bridge honestly', () => {
        expect(localFaceErrorText('something_else')).toBe('Local list failed – something_else');
        expect(localFaceErrorText(undefined)).toBe('Local list failed – bridge unavailable');
    });
});

describe('localFaceStatus', () => {
    it('labels local data honestly and states truncation', () => {
        expect(localFaceStatus(12, false)).toBe('Local vault • 12 items');
        expect(localFaceStatus(500, true)).toBe('Local vault • 500 items • first 500 shown');
    });
});

describe('local search rounds (EXT-1P-058)', () => {
    it('normalizes the query the bridge is asked for', () => {
        expect(localSearchTarget('  GitHub Login ')).toBe('github login');
        expect(localSearchTarget('')).toBe('');
    });

    it('starts no round for an unchanged query, but a blank box restores the list', () => {
        const state = newLocalSearchState();
        expect(localSearchDue(state, 'GitHub Login ')).toBe(true);

        expect(localSearchStart(state, 'GitHub Login ')).toBe(1);
        // Re-typing the same query in any casing/whitespace is not a new round
        // (the box is re-filled on every render).
        expect(localSearchDue(state, 'github login')).toBe(false);
        expect(localSearchDue(state, 'GITHUB LOGIN')).toBe(false);

        // Clearing the box must re-fetch the unfiltered local list.
        expect(localSearchDue(state, '')).toBe(true);
    });

    it('drops a reply that outlived its round', () => {
        const state = newLocalSearchState();
        const first = localSearchStart(state, 'g');
        expect(localSearchStale(state, first)).toBe(false);

        const second = localSearchStart(state, 'gh');
        expect(localSearchStale(state, first)).toBe(true);
        expect(localSearchStale(state, second)).toBe(false);
        // A reply from a round that never happened is stale too.
        expect(localSearchStale(state, second + 1)).toBe(true);
    });
});
