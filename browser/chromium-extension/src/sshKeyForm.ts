/**
 * SSH-key form shaping (EXT-1P-052, parity 5.4 ssh slice — edit face
 * only). The detail block carries public material only (EXT-1P-049: the
 * private key never transits the popup), so this module shapes just the
 * public half's edit; the data block always sends `private_key: ''` and
 * `passphrase: null`, which the native side reads as "keep the stored
 * ones" (there is no create face for this kind — key material enters the
 * vault through native surfaces, not a popup paste field).
 *
 * Pure logic — no DOM, no chrome.*.
 */

export interface SshKeyFields {
    publicKey: string;
    keyType: string;
}

/** The stored values an edit pane was prefilled with. */
export interface SshKeyEditPrefill extends SshKeyFields {
    title: string;
}

export type SshKeyEditShaped =
    | {
          ok: true;
          /** false when nothing changed — the caller skips the request. */
          changed: boolean;
          /** Present ⇒ send the title block. */
          title?: string;
          /** Present ⇒ send the SshKey data block (private/passphrase kept). */
          data?: Record<string, unknown>;
      }
    | { ok: false; error: string };

/** Shape a public-material edit: both fields trim; the private key and
 * passphrase ride as keep-signals (blank/absent) every time. */
export function buildSshKeyEditRequest(
    prefill: SshKeyEditPrefill,
    title: string,
    fields: SshKeyFields
): SshKeyEditShaped {
    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
        return { ok: false, error: 'Name is required' };
    }
    const publicKey = fields.publicKey.trim();
    const keyType = fields.keyType.trim();
    const titleChanged = trimmedTitle !== prefill.title;
    const dataChanged = publicKey !== prefill.publicKey || keyType !== prefill.keyType;
    if (!titleChanged && !dataChanged) {
        return { ok: true, changed: false };
    }
    return {
        ok: true,
        changed: true,
        ...(titleChanged ? { title: trimmedTitle } : {}),
        ...(dataChanged
            ? {
                  data: {
                      SshKey: {
                          private_key: '',
                          public_key: publicKey,
                          key_type: keyType,
                          passphrase: null
                      }
                  }
              }
            : {})
    };
}

/** Detail face → form prefill (native wire names → form fields). */
export function sshKeyPrefill(d: {
    key_type: string;
    public_key: string;
}): SshKeyEditPrefill {
    return {
        title: '',
        publicKey: d.public_key ?? '',
        keyType: d.key_type ?? ''
    };
}
