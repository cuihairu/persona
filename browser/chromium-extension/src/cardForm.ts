/**
 * Bank-card form shaping (EXT-1P-052, parity 5.4 card slice): create and
 * edit share this module, mirroring noteForm/loginForm. Pure logic — no
 * DOM, no chrome.*.
 *
 * The payload rides the externally-tagged BankCard variant on both paths
 * (create_item picks the kind once; update_item's data block is a full
 * replace of the six-field record). The popup never holds the stored CVV
 * (the detail face omits it), so the edit pane's CVV field starts blank
 * and the native side keeps the stored CVV when the block arrives with a
 * blank cvv — leave-blank-to-keep, same doctrine as password rotation.
 */

export interface CardFields {
    cardNumber: string;
    cardholderName: string;
    expiryDate: string;
    cvv: string;
    bankName: string;
    cardType: string;
}

/** The stored values an edit pane was prefilled with — the six record
 * fields (cvv baseline always blank: the popup can't read it) plus the
 * item title. */
export interface CardEditPrefill extends CardFields {
    title: string;
}

export interface CardCreateRequest {
    user_gesture: true;
    title: string;
    data: Record<string, unknown>;
}

export type CardCreateShaped =
    | { ok: true; request: CardCreateRequest }
    | { ok: false; error: string };

export type CardEditShaped =
    | {
          ok: true;
          /** false when nothing changed — the caller skips the request. */
          changed: boolean;
          /** Present ⇒ send the title block. */
          title?: string;
          /** Present ⇒ send the full BankCard data block. */
          data?: Record<string, unknown>;
      }
    | { ok: false; error: string };

/** Trims every card field: whitespace is never meaningful in a card
 * record, unlike a note body. */
function trimCard(fields: CardFields): CardFields {
    return {
        cardNumber: fields.cardNumber.trim(),
        cardholderName: fields.cardholderName.trim(),
        expiryDate: fields.expiryDate.trim(),
        cvv: fields.cvv.trim(),
        bankName: fields.bankName.trim(),
        cardType: fields.cardType.trim()
    };
}

/** Externally-tagged BankCard payload — the wire shape for both faces. */
export function cardData(f: CardFields): Record<string, unknown> {
    return {
        BankCard: {
            card_number: f.cardNumber,
            cardholder_name: f.cardholderName,
            expiry_date: f.expiryDate,
            cvv: f.cvv,
            bank_name: f.bankName,
            card_type: f.cardType
        }
    };
}

/** Shape a create: the title trims and is required; blank non-title
 * fields are allowed (partial cards save fine, like 1Password's). */
export function buildCardCreateRequest(title: string, fields: CardFields): CardCreateShaped {
    const trimmed = title.trim();
    if (!trimmed) {
        return { ok: false, error: 'Name is required' };
    }
    return {
        ok: true,
        request: { user_gesture: true, title: trimmed, data: cardData(trimCard(fields)) }
    };
}

/**
 * Shape an edit as a diff against the prefill. The cvv prefill is always
 * blank (the popup can't read it), so a blank typed cvv is "no change"
 * and never counts as clearing; any other field change (or a typed cvv)
 * sends the full six-field data block.
 */
export function buildCardEditRequest(
    prefill: CardEditPrefill,
    title: string,
    fields: CardFields
): CardEditShaped {
    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
        return { ok: false, error: 'Name is required' };
    }
    const values = trimCard(fields);
    const titleChanged = trimmedTitle !== prefill.title;
    const dataChanged =
        values.cardNumber !== prefill.cardNumber ||
        values.cardholderName !== prefill.cardholderName ||
        values.expiryDate !== prefill.expiryDate ||
        values.cvv !== '' ||
        values.bankName !== prefill.bankName ||
        values.cardType !== prefill.cardType;
    if (!titleChanged && !dataChanged) {
        return { ok: true, changed: false };
    }
    return {
        ok: true,
        changed: true,
        ...(titleChanged ? { title: trimmedTitle } : {}),
        ...(dataChanged ? { data: cardData(values) } : {})
    };
}
