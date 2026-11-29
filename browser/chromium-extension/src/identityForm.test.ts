import { buildIdentityCreateRequest, buildIdentityEditRequest, identityData, type IdentityEditPrefill, type IdentityFields } from './identityForm.js';

const fields = (over: Partial<IdentityFields> = {}): IdentityFields => ({
    firstName: 'Alice',
    lastName: 'Smith',
    username: 'asmith',
    email: 'alice@example.com',
    phone: '',
    birthday: '',
    address: '',
    idNumber: '',
    passportNumber: '',
    driverLicense: '',
    taxId: '',
    organization: '',
    jobTitle: '',
    ...over
});

describe('identityData', () => {
    it('wraps trimmed fields in the externally-tagged Identity variant with blank → null', () => {
        expect(identityData(fields())).toEqual({
            Identity: {
                first_name: 'Alice',
                last_name: 'Smith',
                username: 'asmith',
                email: 'alice@example.com',
                phone: null,
                birthday: null,
                address: null,
                id_number: null,
                passport_number: null,
                driver_license: null,
                tax_id: null,
                organization: null,
                job_title: null
            }
        });
    });
});

describe('buildIdentityCreateRequest', () => {
    it('trims the title and every field', () => {
        const r = buildIdentityCreateRequest('  Me  ', fields({ firstName: ' Alice ' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.request.title).toBe('Me');
        expect((r.request.data.Identity as Record<string, unknown>).first_name).toBe('Alice');
    });

    it('rides an explicit user gesture', () => {
        const r = buildIdentityCreateRequest('t', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.request.user_gesture).toBe(true);
    });

    it('rejects an empty title', () => {
        expect(buildIdentityCreateRequest('', fields()).ok).toBe(false);
    });
});

describe('buildIdentityEditRequest', () => {
    const prefill: IdentityEditPrefill = {
        title: 'Me',
        ...fields()
    };

    it('emits nothing when nothing changed', () => {
        const r = buildIdentityEditRequest(prefill, 'Me', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(false);
        expect(r.title).toBeUndefined();
        expect(r.data).toBeUndefined();
    });

    it('sends only the title block when just the title changed', () => {
        const r = buildIdentityEditRequest(prefill, 'Renamed', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBe('Renamed');
        expect(r.data).toBeUndefined();
    });

    it('a field edit sends the full thirteen-field data block', () => {
        const r = buildIdentityEditRequest(prefill, 'Me', fields({ phone: '+86 555 0100' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBeUndefined();
        const id = r.data!.Identity as Record<string, unknown>;
        expect(id.phone).toBe('+86 555 0100');
        expect(id.email).toBe('alice@example.com');
    });

    it('blanking a filled field is a change (blank clears)', () => {
        const r = buildIdentityEditRequest(prefill, 'Me', fields({ email: '   ' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect((r.data!.Identity as Record<string, unknown>).email).toBe(null);
    });

    it('rejects an empty title', () => {
        expect(buildIdentityEditRequest(prefill, '', fields()).ok).toBe(false);
    });
});
