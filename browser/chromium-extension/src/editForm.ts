/**
 * Pure shaping for the popup edit pane (EXT-1P-051). The pane prefills from
 * the item's stored values, so a field the user did not touch must not ride
 * the request at all: update_item treats a present block as "replace", and
 * every present block lands in item history and the sync oplog — sending
 * unchanged values would turn every save into field-level noise.
 */
import type { UpdateItemRequest } from './nativeBridge.js';

/** The values the pane was prefilled with (the item's stored state). */
export interface EditPrefill {
    title: string;
    username: string;
    url: string;
}

/** What the user typed. Password starts blank ("keep the current one"). */
export interface EditFormValues {
    title: string;
    username: string;
    password: string;
    url: string;
}

export type ShapedEdit =
    | {
          ok: true;
          request: Omit<UpdateItemRequest, 'item_id' | 'user_gesture'>;
          /** What was actually written, applied to the local snapshot so the
           * detail re-render after save shows the state that was stored. */
          applied: { title?: string; username?: string; url?: string };
      }
    | { ok: false; error: string };

/**
 * Diff the form against the prefill and emit only the changed blocks.
 * Title must be non-empty after trim; username/url are trimmed (blank
 * clears the field, matching update_item's trim semantics) and only sent
 * when they differ from the prefill; a blank password is omitted entirely.
 */
export function shapeEdit(prefill: EditPrefill, values: EditFormValues): ShapedEdit {
    const title = values.title.trim();
    if (!title) return { ok: false, error: 'name must not be empty' };
    const request: Omit<UpdateItemRequest, 'item_id' | 'user_gesture'> = {};
    const applied: { title?: string; username?: string; url?: string } = {};
    if (title !== prefill.title) {
        request.title = title;
        applied.title = title;
    }
    const username = values.username.trim();
    if (username !== prefill.username) {
        request.username = username;
        applied.username = username;
    }
    const url = values.url.trim();
    if (url !== prefill.url) {
        request.url = url;
        applied.url = url;
    }
    if (values.password) request.password = values.password;
    return { ok: true, request, applied };
}
