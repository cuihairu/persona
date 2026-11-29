import { buildNoteCreateRequest, buildNoteEditRequest, noteData } from './noteForm.js';

describe('noteData', () => {
    it('wraps the body in the externally-tagged SecureNote variant', () => {
        expect(noteData('hello')).toEqual({ SecureNote: { note: 'hello' } });
    });
});

describe('buildNoteCreateRequest', () => {
    it('trims the title and keeps the note verbatim', () => {
        const r = buildNoteCreateRequest('  Trip notes  ', '  keep spacing\n');
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.request.title).toBe('Trip notes');
        expect(r.request.data).toEqual({ SecureNote: { note: '  keep spacing\n' } });
    });

    it('rides an explicit user gesture', () => {
        const r = buildNoteCreateRequest('t', '');
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.request.user_gesture).toBe(true);
    });

    it('rejects an empty title', () => {
        expect(buildNoteCreateRequest('', 'x').ok).toBe(false);
        expect(buildNoteCreateRequest('   ', 'x').ok).toBe(false);
    });
});

describe('buildNoteEditRequest', () => {
    const prefill = { title: 'Trip notes', note: 'original body' };

    it('emits nothing when nothing changed', () => {
        const r = buildNoteEditRequest(prefill, 'Trip notes', 'original body');
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(false);
        expect(r.title).toBeUndefined();
        expect(r.note).toBeUndefined();
    });

    it('sends only the title block when just the title changed', () => {
        const r = buildNoteEditRequest(prefill, 'Renamed', 'original body');
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBe('Renamed');
        expect(r.note).toBeUndefined();
    });

    it('sends only the data block when just the note changed', () => {
        const r = buildNoteEditRequest(prefill, 'Trip notes', 'new body');
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBeUndefined();
        expect(r.note).toBe('new body');
    });

    it('sends both blocks when both changed', () => {
        const r = buildNoteEditRequest(prefill, 'Renamed', 'new body');
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBe('Renamed');
        expect(r.note).toBe('new body');
    });

    it('rejects a whitespace-only title (same as shapeEdit)', () => {
        expect(buildNoteEditRequest(prefill, '   ', 'original body').ok).toBe(false);
    });

    it('rejects an empty title', () => {
        expect(buildNoteEditRequest(prefill, '', 'x').ok).toBe(false);
    });

    it('compares the note verbatim — whitespace differences are changes', () => {
        const r = buildNoteEditRequest(prefill, 'Trip notes', 'original body ');
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.note).toBe('original body ');
    });
});
