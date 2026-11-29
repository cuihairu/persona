/**
 * Identity form shaping (EXT-1P-052, parity 5.4 identity slice): create
 * and edit share this module, mirroring cardForm. Pure logic — no DOM,
 * no chrome.*.
 *
 * The payload rides the externally-tagged Identity variant on both paths
 * (create_item picks the kind once; update_item's data block is a full
 * replace of the record). An identity carries no concealed values — the
 * detail face shows every field — so the edit pane gets a full prefill
 * and blank means clear (the ordinary present-and-blank semantics; no
 * native keep-merge needed, unlike the card's cvv).
 */

export interface IdentityFields {
    firstName: string;
    lastName: string;
    username: string;
    email: string;
    phone: string;
    birthday: string;
    address: string;
    idNumber: string;
    passportNumber: string;
    driverLicense: string;
    taxId: string;
    organization: string;
    jobTitle: string;
}

/** The stored values an edit pane was prefilled with. */
export interface IdentityEditPrefill extends IdentityFields {
    title: string;
}

export interface IdentityCreateRequest {
    user_gesture: true;
    title: string;
    data: Record<string, unknown>;
}

export type IdentityCreateShaped =
    | { ok: true; request: IdentityCreateRequest }
    | { ok: false; error: string };

export type IdentityEditShaped =
    | {
          ok: true;
          /** false when nothing changed — the caller skips the request. */
          changed: boolean;
          /** Present ⇒ send the title block. */
          title?: string;
          /** Present ⇒ send the full Identity data block. */
          data?: Record<string, unknown>;
      }
    | { ok: false; error: string };

/** Blank clears an optional field; first/last name stay plain strings. */
function trimIdentity(f: IdentityFields): IdentityFields {
    return {
        firstName: f.firstName.trim(),
        lastName: f.lastName.trim(),
        username: f.username.trim(),
        email: f.email.trim(),
        phone: f.phone.trim(),
        birthday: f.birthday.trim(),
        address: f.address.trim(),
        idNumber: f.idNumber.trim(),
        passportNumber: f.passportNumber.trim(),
        driverLicense: f.driverLicense.trim(),
        taxId: f.taxId.trim(),
        organization: f.organization.trim(),
        jobTitle: f.jobTitle.trim()
    };
}

/** Externally-tagged Identity payload — the wire shape for both faces. */
export function identityData(f: IdentityFields): Record<string, unknown> {
    const opt = (v: string) => (v === '' ? null : v);
    return {
        Identity: {
            first_name: f.firstName,
            last_name: f.lastName,
            username: opt(f.username),
            email: opt(f.email),
            phone: opt(f.phone),
            birthday: opt(f.birthday),
            address: opt(f.address),
            id_number: opt(f.idNumber),
            passport_number: opt(f.passportNumber),
            driver_license: opt(f.driverLicense),
            tax_id: opt(f.taxId),
            organization: opt(f.organization),
            job_title: opt(f.jobTitle)
        }
    };
}

/** Shape a create: the title trims and is required; every identity field
 * is optional in practice (blank → null). */
export function buildIdentityCreateRequest(
    title: string,
    fields: IdentityFields
): IdentityCreateShaped {
    const trimmed = title.trim();
    if (!trimmed) {
        return { ok: false, error: 'Name is required' };
    }
    return {
        ok: true,
        request: { user_gesture: true, title: trimmed, data: identityData(trimIdentity(fields)) }
    };
}

/**
 * Shape an edit as a diff against the prefill: only changed blocks ride
 * the request. A changed record field sends the full thirteen-field data
 * block (full replace).
 */
export function buildIdentityEditRequest(
    prefill: IdentityEditPrefill,
    title: string,
    fields: IdentityFields
): IdentityEditShaped {
    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
        return { ok: false, error: 'Name is required' };
    }
    const v = trimIdentity(fields);
    const titleChanged = trimmedTitle !== prefill.title;
    const dataChanged =
        v.firstName !== prefill.firstName ||
        v.lastName !== prefill.lastName ||
        v.username !== prefill.username ||
        v.email !== prefill.email ||
        v.phone !== prefill.phone ||
        v.birthday !== prefill.birthday ||
        v.address !== prefill.address ||
        v.idNumber !== prefill.idNumber ||
        v.passportNumber !== prefill.passportNumber ||
        v.driverLicense !== prefill.driverLicense ||
        v.taxId !== prefill.taxId ||
        v.organization !== prefill.organization ||
        v.jobTitle !== prefill.jobTitle;
    if (!titleChanged && !dataChanged) {
        return { ok: true, changed: false };
    }
    return {
        ok: true,
        changed: true,
        ...(titleChanged ? { title: trimmedTitle } : {}),
        ...(dataChanged ? { data: identityData(v) } : {})
    };
}
