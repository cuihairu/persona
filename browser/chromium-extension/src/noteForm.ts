/**
 * Secure-note form shaping (EXT-1P-052, bridge protocol v10): the create
 * and edit faces share this module so both popup panes speak the same
 * payload dialect. Pure logic — no DOM, no chrome.* — mirroring
 * loginForm/newItemForm/editForm.
 *
 * The note body rides the externally-tagged CredentialData block
 * (`{"SecureNote": { note }}`) on both paths; the create picks the kind
 * once and update_item can never change it afterwards.
 */

/** Request body for create_item (popup sends no username/url/tags for a
 * note — notes don't bind to a site). */
export interface NoteCreateRequest {
    user_gesture: true;
    title: string;
    data: Record<string, unknown>;
}

export type NoteCreateShaped =
    | { ok: true; request: NoteCreateRequest }
    | { ok: false; error: string };

/** The stored values an edit pane was prefilled with — the diff baseline. */
export interface NoteEditPrefill {
    title: string;
    note: string;
}

export type NoteEditShaped =
    | {
          ok: true;
          /** false when nothing changed — the caller skips the request. */
          changed: boolean;
          /** Present ⇒ send the title block. */
          title?: string;
          /** Present ⇒ send the data block. */
          note?: string;
      }
    | { ok: false; error: string };

/** Externally-tagged SecureNote payload — the wire shape for both faces. */
export function noteData(note: string): Record<string, unknown> {
    return { SecureNote: { note } };
}

/**
 * Shape a create: the title trims and is required; the note body is kept
 * verbatim (whitespace in a note is content, unlike a login's username).
 */
export function buildNoteCreateRequest(title: string, note: string): NoteCreateShaped {
    const trimmed = title.trim();
    if (!trimmed) {
        return { ok: false, error: 'Name is required' };
    }
    return {
        ok: true,
        request: { user_gesture: true, title: trimmed, data: noteData(note) }
    };
}

/**
 * Shape an edit as a diff against the prefill: only changed blocks ride
 * the request (present ⇒ replace), matching shapeEdit's login semantics.
 * Title trims; the note compares and sends verbatim.
 */
export function buildNoteEditRequest(
    prefill: NoteEditPrefill,
    title: string,
    note: string
): NoteEditShaped {
    const trimmed = title.trim();
    if (!trimmed) {
        return { ok: false, error: 'Name is required' };
    }
    const titleChanged = trimmed !== prefill.title;
    const noteChanged = note !== prefill.note;
    if (!titleChanged && !noteChanged) {
        return { ok: true, changed: false };
    }
    return {
        ok: true,
        changed: true,
        ...(titleChanged ? { title: trimmed } : {}),
        ...(noteChanged ? { note } : {})
    };
}
