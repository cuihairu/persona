/**
 * Popup "New login item" form model. The request shape must keep mirroring
 * the native save_credential gates (save.rs): non-empty password, http(s)
 * origin, user gesture, optional username/name omitted when blank — the
 * native create branch derives the item name from the origin host when
 * name_hint is absent and rejects empty secrets.
 */

import { extractOrigin, buildNewItemRequest } from './newItemForm.js';

describe('extractOrigin', () => {
    it('keeps http(s) origins and strips path/query', () => {
        expect(extractOrigin('https://github.com/acme/repo?x=1')).toBe('https://github.com');
        expect(extractOrigin('http://localhost:8123/login.html')).toBe('http://localhost:8123');
    });

    it('rejects non-web schemes, junk, and missing urls', () => {
        expect(extractOrigin('chrome://extensions')).toBeNull();
        expect(extractOrigin('edge://settings')).toBeNull();
        expect(extractOrigin('file:///tmp/page.html')).toBeNull();
        expect(extractOrigin('about:blank')).toBeNull();
        expect(extractOrigin('ftp://example.com')).toBeNull();
        expect(extractOrigin('not a url')).toBeNull();
        expect(extractOrigin('')).toBeNull();
        expect(extractOrigin(null)).toBeNull();
        expect(extractOrigin(undefined)).toBeNull();
    });
});

describe('buildNewItemRequest', () => {
    const origin = 'https://example.com';
    const fields = { name: '', username: '', password: 'secret' };

    function expectOk(r: ReturnType<typeof buildNewItemRequest>) {
        if (!r.ok) throw new Error(`expected ok, got: ${r.error}`);
        return r.request;
    }

    it('requires a password (the host refuses empty secrets)', () => {
        const r = buildNewItemRequest({ ...fields, password: '' }, origin);
        expect(r.ok).toBe(false);
        if (!r.ok) expect(r.error).toContain('Password');
    });

    it('requires an http(s) origin (native parses origin to host)', () => {
        const r = buildNewItemRequest(fields, null);
        expect(r.ok).toBe(false);
        if (!r.ok) expect(r.error).toContain('http(s)');
    });

    it('shapes a minimal request with only the required fields', () => {
        const request = expectOk(buildNewItemRequest(fields, origin));
        expect(request).toEqual({ origin, user_gesture: true, password: 'secret' });
    });

    it('carries a user gesture flag for the native silent-write gate', () => {
        expect(expectOk(buildNewItemRequest(fields, origin)).user_gesture).toBe(true);
    });

    it('trims optional username and name', () => {
        const request = expectOk(buildNewItemRequest(
            { name: '  GitHub  ', username: '  octo@example.com ', password: 'secret' },
            origin
        ));
        expect(request.username).toBe('octo@example.com');
        expect(request.name_hint).toBe('GitHub');
    });

    it('omits blank optional fields instead of sending empty strings', () => {
        const request = expectOk(buildNewItemRequest(
            { name: '   ', username: '', password: 'secret' },
            origin
        ));
        expect('username' in request).toBe(false);
        expect('name_hint' in request).toBe(false);
    });
});
