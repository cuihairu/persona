import { buildApiKeyCreateRequest, buildApiKeyEditRequest, apiKeyPrefill, parsePermissions, toExpiresAt, fromExpiresAt, apiKeyData, type ApiKeyEditPrefill, type ApiKeyFields } from './apiKeyForm.js';

const fields = (over: Partial<ApiKeyFields> = {}): ApiKeyFields => ({
    apiKey: 'sk-live-abc123',
    apiSecret: '',
    token: '',
    permissions: '',
    expiresAt: '',
    ...over
});

describe('helpers', () => {
    it('parsePermissions splits, trims and drops empties', () => {
        expect(parsePermissions('read, write , , admin')).toEqual(['read', 'write', 'admin']);
        expect(parsePermissions('')).toEqual([]);
    });

    it('toExpiresAt maps a date to midnight-UTC RFC3339', () => {
        expect(toExpiresAt('2029-12-31')).toBe('2029-12-31T00:00:00Z');
        expect(toExpiresAt('  ')).toBe(null);
        expect(toExpiresAt('nonsense')).toBe('nonsense');
    });

    it('fromExpiresAt slices the date back off the wire form', () => {
        expect(fromExpiresAt('2029-12-31T00:00:00Z')).toBe('2029-12-31');
        expect(fromExpiresAt(undefined)).toBe('');
    });
});

describe('apiKeyData', () => {
    it('wraps fields in the externally-tagged ApiKey variant, blanks → null', () => {
        expect(apiKeyData(fields({ apiSecret: ' sec ' }))).toEqual({
            ApiKey: {
                api_key: 'sk-live-abc123',
                api_secret: 'sec',
                token: null,
                permissions: [],
                expires_at: null
            }
        });
    });
});

describe('buildApiKeyCreateRequest', () => {
    it('trims the title and requires the key value', () => {
        expect(buildApiKeyCreateRequest('  CI token  ', fields()).ok).toBe(true);
        expect(buildApiKeyCreateRequest('', fields()).ok).toBe(false);
        expect(buildApiKeyCreateRequest('t', fields({ apiKey: '  ' })).ok).toBe(false);
    });

    it('rides an explicit user gesture', () => {
        const r = buildApiKeyCreateRequest('t', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.request.user_gesture).toBe(true);
    });
});

describe('buildApiKeyEditRequest', () => {
    const prefill: ApiKeyEditPrefill = {
        title: 'CI token',
        apiKey: 'sk-live-abc123',
        apiSecret: '',
        token: '',
        permissions: '',
        expiresAt: '',
        expiresWire: ''
    };

    it('emits nothing when nothing changed (untouched date stays put)', () => {
        const r = buildApiKeyEditRequest(prefill, 'CI token', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(false);
    });

    it('an untouched stored date does not diff against its midnight rewrite', () => {
        const withDate: ApiKeyEditPrefill = {
            ...prefill,
            expiresAt: '2029-12-31',
            expiresWire: '2029-12-31T00:00:00Z'
        };
        const r = buildApiKeyEditRequest(withDate, 'CI token', fields({ expiresAt: '2029-12-31' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(false);
    });

    it('sends only the title block when just the title changed', () => {
        const r = buildApiKeyEditRequest(prefill, 'Renamed', fields());
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBe('Renamed');
        expect(r.data).toBeUndefined();
    });

    it('a permission edit sends the full data block with the parsed list', () => {
        const r = buildApiKeyEditRequest(prefill, 'CI token', fields({ permissions: 'read, write' }));
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBeUndefined();
        const key = r.data!.ApiKey as Record<string, unknown>;
        expect(key.permissions).toEqual(['read', 'write']);
        expect(key.api_key).toBe('sk-live-abc123');
    });

    it('rejects an empty title', () => {
        expect(buildApiKeyEditRequest(prefill, '', fields()).ok).toBe(false);
    });
});

describe('apiKeyPrefill', () => {
    it('maps the native wire block to form fields', () => {
        expect(
            apiKeyPrefill({
                api_key: 'sk-1',
                api_secret: 's1',
                permissions: ['read'],
                expires_at: '2030-01-02T03:04:05Z'
            })
        ).toEqual({
            title: '',
            apiKey: 'sk-1',
            apiSecret: 's1',
            token: '',
            permissions: 'read',
            expiresAt: '2030-01-02',
            expiresWire: '2030-01-02T03:04:05Z'
        });
    });
});
