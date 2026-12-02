import { localFaceErrorText, localFaceStatus, localRowFacts, localRowSubtitle, type LocalRowFacts } from './popupLocalList';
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
    it('maps kind/favorite and leaves tags empty (v11 carries no tag metadata)', () => {
        const facts = localRowFacts([
            row({ credential_type: 'bank_card', is_favorite: true }),
            row({})
        ]);
        expect(facts).toEqual([
            { kind: 'bank_card', favorite: true, tags: [], hasAttachments: false },
            { kind: 'password', favorite: false, tags: [], hasAttachments: false }
        ] satisfies LocalRowFacts[]);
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
