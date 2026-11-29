import { buildCardCreateRequest, buildCardEditRequest, cardData, type CardEditPrefill, type CardFields } from './cardForm.js';

const fields = (over: Partial<CardFields> = {}): CardFields => ({
    cardNumber: '4111 1111 1111 1111',
    cardholderName: 'ALICE SMITH',
    expiryDate: '12/29',
    cvv: '',
    bankName: 'Example Bank',
    cardType: 'visa',
    ...over
});

describe('cardData', () => {
    it('wraps the six trimmed fields in the externally-tagged BankCard variant', () => {
        expect(cardData(fields({ cvv: '321' }))).toEqual({
            BankCard: {
                card_number: '4111 1111 1111 1111',
                cardholder_name: 'ALICE SMITH',
                expiry_date: '12/29',
                cvv: '321',
                bank_name: 'Example Bank',
                card_type: 'visa'
            }
        });
    });
});

describe('buildCardCreateRequest', () => {
    it('trims the title and every card field', () => {
        const r = buildCardCreateRequest('  Travel card  ', fields({ cardNumber: ' 4111 ' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.request.title).toBe('Travel card');
        expect((r.request.data.BankCard as Record<string, string>).card_number).toBe('4111');
    });

    it('rides an explicit user gesture', () => {
        const r = buildCardCreateRequest('t', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.request.user_gesture).toBe(true);
    });

    it('allows blank card fields (partial cards save fine)', () => {
        const r = buildCardCreateRequest('Draft card', fields({ cardNumber: '', cvv: '', bankName: '' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect((r.request.data.BankCard as Record<string, string>).card_number).toBe('');
    });

    it('rejects an empty title', () => {
        expect(buildCardCreateRequest('', fields()).ok).toBe(false);
        expect(buildCardCreateRequest('   ', fields()).ok).toBe(false);
    });
});

describe('buildCardEditRequest', () => {
    const prefill: CardEditPrefill = { ...fields({ cvv: '' }), title: 'Travel card' };

    it('emits nothing when nothing changed (blank cvv is not a change)', () => {
        const r = buildCardEditRequest(prefill, 'Travel card', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(false);
        expect(r.title).toBeUndefined();
        expect(r.data).toBeUndefined();
    });

    it('sends only the title block when just the title changed', () => {
        const r = buildCardEditRequest(prefill, 'Renamed', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBe('Renamed');
        expect(r.data).toBeUndefined();
    });

    it('sends the full data block when any record field changed', () => {
        const r = buildCardEditRequest(prefill, 'Travel card', fields({ expiryDate: '11/30' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBeUndefined();
        const card = r.data!.BankCard as Record<string, string>;
        expect(card.expiry_date).toBe('11/30');
        expect(card.cvv).toBe('');
    });

    it('a typed cvv alone counts as a change and rides the block', () => {
        const r = buildCardEditRequest(prefill, 'Travel card', fields({ cvv: ' 999 ' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect((r.data!.BankCard as Record<string, string>).cvv).toBe('999');
    });

    it('rejects an empty title', () => {
        expect(buildCardEditRequest(prefill, '', fields()).ok).toBe(false);
    });

    it('blanking a non-secret field is a change (present-blank clears)', () => {
        const r = buildCardEditRequest(prefill, 'Travel card', fields({ bankName: '   ' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect((r.data!.BankCard as Record<string, string>).bank_name).toBe('');
    });
});
