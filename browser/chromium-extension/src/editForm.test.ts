/**
 * editForm tests: the edit pane's request shaping. update_item treats a
 * present block as "replace" and every present block lands in item history
 * and sync, so a field the user did not touch must stay out of the request —
 * including the url, which the pane prefills from the stored (full) value,
 * never from the origin-truncated detail target.
 */

import { shapeEdit } from './editForm.js';

const prefill = {
    title: 'GitHub',
    username: 'octo@example.com',
    url: 'https://github.com/login'
};

const typed = (over: Partial<{ title: string; username: string; password: string; url: string }>) => ({
    title: over.title ?? prefill.title,
    username: over.username ?? prefill.username,
    password: over.password ?? '',
    url: over.url ?? prefill.url
});

describe('shapeEdit', () => {
    it('emits nothing when no field changed and no password was typed', () => {
        const shaped = shapeEdit(prefill, typed({}));
        expect(shaped.ok).toBe(true);
        if (shaped.ok) {
            expect(shaped.request).toEqual({});
            expect(shaped.applied).toEqual({});
        }
    });

    it('keeps an untouched url out of the request (no path stripping)', () => {
        const shaped = shapeEdit(prefill, typed({ title: 'GitHub Work' }));
        expect(shaped.ok).toBe(true);
        if (shaped.ok) {
            expect(shaped.request.title).toBe('GitHub Work');
            expect(shaped.request.url).toBeUndefined();
            expect(shaped.request.username).toBeUndefined();
            expect(shaped.applied).toEqual({ title: 'GitHub Work' });
        }
    });

    it('omits a blank password (keep the current one)', () => {
        const shaped = shapeEdit(prefill, typed({ title: 'Renamed' }));
        if (shaped.ok) expect(shaped.request.password).toBeUndefined();
        const rotated = shapeEdit(prefill, typed({ title: 'Renamed', password: 'n3w-pass' }));
        if (rotated.ok) expect(rotated.request.password).toBe('n3w-pass');
    });

    it('rejects an empty or whitespace-only name', () => {
        expect(shapeEdit(prefill, typed({ title: '' })).ok).toBe(false);
        expect(shapeEdit(prefill, typed({ title: '   ' })).ok).toBe(false);
    });

    it('sends a blank username to clear the field', () => {
        const shaped = shapeEdit(prefill, typed({ username: '' }));
        expect(shaped.ok).toBe(true);
        if (shaped.ok) {
            expect(shaped.request.username).toBe('');
            expect(shaped.applied.username).toBe('');
        }
    });

    it('does not count whitespace-only edits as changes', () => {
        const shaped = shapeEdit(prefill, typed({ username: '  octo@example.com  ', url: ' https://github.com/login ' }));
        expect(shaped.ok).toBe(true);
        if (shaped.ok) {
            expect(shaped.request.username).toBeUndefined();
            expect(shaped.request.url).toBeUndefined();
        }
    });

    it('sends a genuinely changed url verbatim', () => {
        const shaped = shapeEdit(prefill, typed({ url: 'https://example.org/path?q=1' }));
        expect(shaped.ok).toBe(true);
        if (shaped.ok) {
            expect(shaped.request.url).toBe('https://example.org/path?q=1');
            expect(shaped.applied.url).toBe('https://example.org/path?q=1');
        }
    });
});
