/**
 * Right-pane item detail: field rows with copy actions and a live 2FA code.
 *
 * Zero-knowledge layout: secret values never reach the extension, so the
 * password row shows a masked placeholder whose only action is "Copy" —
 * the native side copies and clears the clipboard on its own timer
 * (clear_after_seconds). The 2FA row lazily loads a live code and keeps a
 * countdown ticking against its period, refreshing at expiry.
 *
 * All side effects arrive through DetailActions so tests can stub them.
 */

export interface DetailTarget {
    itemId: string;
    title: string;
    /** username hint / url shown under the title */
    subtitle?: string;
    credentialType?: string;
    /** origin the native bridge should scope copy/fill calls to */
    url?: string;
    /** bank-card display fields (get_item_detail); presence flips the
     * detail face to the card layout. CVV is deliberately absent —
     * copy-only, never rendered. */
    card?: CardDetailFields;
    /** Identity face (get_item_detail): profile + ID document fields.
     * Documents render (the pane is a deliberate, session-gated read)
     * but every row is display-only — no copy roles. */
    identity?: IdentityDetailFields;
    /** Secure-note body (get_item_detail): read-only text, pre-wrap.
     * No copy role — the native copy whitelist has no note arm. */
    secureNote?: { note: string };
    /** API credential fields (get_item_detail). Secret/token mask to
     * dots and are copy-only (same zero-knowledge treatment as the
     * password row); key/permissions/expiry render. */
    apiKey?: ApiKeyDetailFields;
    /** SSH key face (EXT-1P-049): public material only. The private key
     * has no row at all — the agent signs with it in-process. */
    sshKey?: SshKeyDetailFields;
    /** Attachment metadata rows (list_attachments). Undefined when the
     * listing failed or predates the command — no section renders. */
    attachments?: DetailAttachment[];
    /** Added/Updated/Last used metadata footer (get_item_detail). */
    timestamps?: DetailTimestamps;
    /** Structured custom fields (get_item_detail fields[]). Concealed
     * values never reach the DOM — copy-only via `custom:<id>`. */
    fields?: DetailCustomField[];
    /** Favorite flag (get_item_detail / vault meta). Undefined = the
     * payload predates set_favorite; no star is rendered. */
    isFavorite?: boolean;
    source: 'vault' | 'suggestion';
}

export interface DetailCustomField {
    id: string;
    label: string;
    /** omitted for concealed fields — copy-only */
    value?: string;
    fieldType: 'text' | 'concealed' | 'date';
    /** optional 1P-style section grouping */
    section?: string;
}

export interface DetailTimestamps {
    createdAt: string;
    updatedAt: string;
    /** absent when the item was never read */
    lastUsedAt?: string;
}

export interface CardDetailFields {
    cardNumber?: string;
    cardholderName?: string;
    expiryDate?: string;
    bankName?: string;
    cardType?: string;
}

/** Mirrors the native GetItemDetailIdentity payload (protocol v9):
 * names always present, everything else omitted when blank. */
export interface IdentityDetailFields {
    first_name: string;
    last_name: string;
    username?: string;
    email?: string;
    phone?: string;
    birthday?: string;
    address?: string;
    id_number?: string;
    passport_number?: string;
    driver_license?: string;
    tax_id?: string;
    organization?: string;
    job_title?: string;
}

/** Mirrors the native GetItemDetailApiKey payload (protocol v9):
 * key always present, everything else omitted when blank. */
export interface ApiKeyDetailFields {
    api_key: string;
    api_secret?: string;
    token?: string;
    permissions?: string[];
    expires_at?: string;
}

/** Mirrors the native GetItemDetailSshKey payload (EXT-1P-049): public
 * material only — no private-key field exists on the wire block. */
export interface SshKeyDetailFields {
    key_type: string;
    public_key: string;
    fingerprint?: string;
}

/** One attachment's metadata row (list_attachments payload subset). */
export interface DetailAttachment {
    id: string;
    filename: string;
    mime_type?: string;
    size: number;
    is_encrypted?: boolean;
}

export interface CopyOutcome {
    ok: boolean;
    clearAfterSeconds?: number;
    error?: string;
}

export interface TotpPayload {
    code: string;
    remainingSeconds: number;
    period: number;
}

export interface DetailActions {
    copyField(field: CopyRole): Promise<CopyOutcome>;
    loadTotp(): Promise<TotpPayload | { error: string }>;
    /** fill the active page tab; label overrides the default button text */
    fill?: () => void;
    fillLabel?: string;
    /** open the edit pane for this item (EXT-1P-051); wired by the popup
     * only for kinds with an edit form — unwired kinds show no button */
    edit?: () => void;
    /** Open & Fill (1P website row): open the item's url in a new tab and
     * relay the fill once it loads. Wired by the popup only when the
     * target carries a url. */
    openAndFill?: () => void;
    /** persist the favorite flip (set_favorite); resolves to the new
     * state, or null when the native write failed (star stays put) */
    toggleFavorite?: () => Promise<boolean | null>;
    /** hand an attachment's decrypted bytes to the browser's download
     * flow (popup does the blob/data-URL plumbing) */
    downloadAttachment?: (attachment: DetailAttachment) => void;
    /** delete an attachment (blob + metadata); the popup refreshes the
     * pane when the native write answers */
    removeAttachment?: (attachment: DetailAttachment) => void;
}

let totpTimer: ReturnType<typeof setInterval> | null = null;
let totpToken = 0;
let clearNoteTimer: ReturnType<typeof setInterval> | null = null;
let clearNoteToken = 0;

/** Stop every detail-pane timer (live code + clipboard countdown) and
 * invalidate any in-flight loads. Call before re-render or teardown. */
export function clearTotpTicker(): void {
    if (totpTimer !== null) {
        clearInterval(totpTimer);
        totpTimer = null;
    }
    totpToken++;
    stopClearNote();
}

/** Group a code for reading: 123 456 / 1234 5678. */
export function groupCode(code: string): string {
    const clean = code.replace(/\s+/g, '');
    if (clean.length <= 4) return clean;
    if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
    const groups: string[] = [];
    for (let i = 0; i < clean.length; i += 3) groups.push(clean.slice(i, i + 3));
    // fold a trailing 1-2 char group into the previous one
    if (groups.length > 1 && groups[groups.length - 1].length < 3) {
        const last = groups.pop() as string;
        groups[groups.length - 1] += last;
    }
    return groups.join(' ');
}

type Role =
    | 'username'
    | 'password'
    | 'totp'
    | 'card_number'
    | 'cardholder_name'
    | 'expiry_date'
    | 'cvv'
    /** API credential machine secrets (EXT-1P-028) */
    | 'api_key'
    | 'api_secret'
    | 'token';
/** Known field names plus `custom:<id>` addressing for structured custom
 * fields. The native side enforces the real whitelist. */
export type CopyRole = Role | (string & {});

export function renderDetail(root: HTMLElement, target: DetailTarget, actions: DetailActions): void {
    clearTotpTicker();
    stopClearNote();
    root.textContent = '';

    const empty = document.createElement('div');
    empty.className = 'detail-empty';
    empty.hidden = true;
    root.appendChild(empty);

    const body = document.createElement('div');
    body.className = 'detail-body';
    root.appendChild(body);

    // header: glyph, title/subtitle, type chip
    const head = document.createElement('div');
    head.className = 'detail-head';

    const glyph = document.createElement('div');
    glyph.className = 'glyph';
    glyph.textContent = glyphFor(target);
    head.appendChild(glyph);

    const headMeta = document.createElement('div');
    headMeta.className = 'meta';
    const t = document.createElement('div');
    t.className = 't';
    t.textContent = target.title;
    headMeta.appendChild(t);
    if (target.subtitle) {
        const s = document.createElement('div');
        s.className = 's';
        s.textContent = target.subtitle;
        headMeta.appendChild(s);
    }
    head.appendChild(headMeta);

    if (target.credentialType) {
        const chip = document.createElement('span');
        chip.className = 'chip';
        chip.textContent = target.credentialType;
        head.appendChild(chip);
    }

    // Favorite star (set_favorite): renders only when the payload carries
    // the flag; the flip is optimistic-free — the glyph moves only after
    // the native write answers.
    if (target.isFavorite !== undefined && actions.toggleFavorite) {
        const star = document.createElement('button');
        star.className = 'fav-toggle';
        star.dataset.role = 'fav-toggle';
        const paint = (fav: boolean) => {
            star.textContent = fav ? '★' : '☆';
            star.title = fav ? 'Remove from favorites' : 'Add to favorites';
            star.setAttribute('aria-pressed', String(fav));
        };
        paint(target.isFavorite);
        star.addEventListener('click', () => {
            void (async () => {
                star.disabled = true;
                const next = await actions.toggleFavorite?.();
                star.disabled = false;
                if (next !== null && next !== undefined) paint(next);
            })();
        });
        head.appendChild(star);
    }
    body.appendChild(head);

    const rows = document.createElement('div');
    rows.className = 'detail-rows';

    if (isCardTarget(target)) {
        appendCardRows(rows, target, actions, body);
    } else if (isIdentityTarget(target)) {
        appendIdentityRows(rows, target, actions, body);
    } else if (isSecureNoteTarget(target)) {
        appendSecureNoteRows(rows, target, actions, body);
    } else if (isApiKeyTarget(target)) {
        appendApiKeyRows(rows, target, actions, body);
    } else if (isSshKeyTarget(target)) {
        appendSshKeyRows(rows, target, actions, body);
    } else {
        appendFieldRow(rows, 'Username', target.subtitle ?? '—', target.subtitle ? 'username' : null, actions, body);
        appendFieldRow(rows, 'Password', '••••••••', 'password', actions, body);
        appendTotpRow(rows, target, actions);
    }
    if (target.url && actions.openAndFill) {
        appendWebsiteRow(rows, target, actions);
    }

    appendCustomFields(rows, target, actions, body);
    appendAttachments(rows, target, actions);

    body.appendChild(rows);

    if (actions.fill) {
        const fillBtn = document.createElement('button');
        fillBtn.className = 'action';
        fillBtn.textContent = actions.fillLabel ?? 'Fill on page';
        fillBtn.addEventListener('click', () => actions.fill?.());
        body.appendChild(fillBtn);
    }

    // Edit (EXT-1P-051): secondary action next to fill; the popup wires
    // it only where an edit form exists.
    if (actions.edit) {
        const editBtn = document.createElement('button');
        editBtn.className = 'action secondary';
        editBtn.dataset.role = 'edit-item';
        editBtn.textContent = 'Edit';
        editBtn.addEventListener('click', () => actions.edit?.());
        body.appendChild(editBtn);
    }

    const status = document.createElement('div');
    status.className = 'detail-status';
    status.dataset.role = 'status';
    body.appendChild(status);

    appendMetaFooter(body, target);

    const note = document.createElement('div');
    note.className = 'detail-note';
    note.textContent = 'Secrets stay in the native app — copies auto-clear.';
    body.appendChild(note);

    const hints = document.createElement('div');
    hints.className = 'detail-hints';
    for (const [key, label] of [
        ['↑↓', 'Navigate'],
        ['Enter', 'Fill / open'],
        ['Esc', 'Back'],
        ['/', 'Search']
    ]) {
        const line = document.createElement('span');
        const k = document.createElement('kbd');
        k.textContent = key;
        line.appendChild(k);
        line.appendChild(document.createTextNode(label));
        hints.appendChild(line);
    }
    body.appendChild(hints);
}

function appendFieldRow(
    rows: HTMLElement,
    label: string,
    value: string,
    role: CopyRole | null,
    actions: DetailActions,
    body: HTMLElement,
    masked = false
): void {
    const row = document.createElement('div');
    row.className = 'drow';

    const lab = document.createElement('div');
    lab.className = 'dlabel';
    lab.textContent = label;
    row.appendChild(lab);

    const val = document.createElement('div');
    val.className = 'dvalue';
    const hidden = masked || role === 'password' || role === 'cvv';
    if (hidden) val.classList.add('dots');
    val.textContent = value;
    val.title = hidden ? 'Hidden — copy instead (auto-clears)' : value;
    row.appendChild(val);

    if (role) {
        const btn = document.createElement('button');
        btn.className = 'action secondary';
        btn.textContent = 'Copy';
        btn.addEventListener('click', () => {
            void doCopy(role, actions, body, label);
        });
        row.appendChild(btn);
    }
    rows.appendChild(row);
}

/** 1P website row: the item's url with an Open & Fill action — opens a
 * new tab and relays the fill once it loads (popupOpenFill). The button
 * carries data-role so the demo driver can click the real path. */
function appendWebsiteRow(rows: HTMLElement, target: DetailTarget, actions: DetailActions): void {
    const row = document.createElement('div');
    row.className = 'drow';

    const lab = document.createElement('div');
    lab.className = 'dlabel';
    lab.textContent = 'Website';
    row.appendChild(lab);

    const val = document.createElement('div');
    val.className = 'dvalue';
    let display = target.url ?? '';
    try {
        display = new URL(target.url ?? '').host || display;
    } catch {
        // keep the raw string — demo/shim urls may not parse
    }
    val.textContent = display;
    val.title = target.url ?? display;
    row.appendChild(val);

    const btn = document.createElement('button');
    btn.className = 'action secondary';
    btn.textContent = 'Open & fill';
    btn.dataset.role = 'open-and-fill';
    btn.addEventListener('click', () => actions.openAndFill?.());
    row.appendChild(btn);

    rows.appendChild(row);
}

/** 1P-style Custom Fields section: one row per field, copy via
 * `custom:<id>`. Concealed values render masked — the secret never
 * reaches the DOM. Section headers group fields when present. */
function appendCustomFields(
    rows: HTMLElement,
    target: DetailTarget,
    actions: DetailActions,
    body: HTMLElement
): void {
    if (!target.fields?.length) return;
    const head = document.createElement('div');
    head.className = 'dsection';
    head.textContent = 'Custom Fields';
    rows.appendChild(head);
    let lastSection: string | null = null;
    for (const f of target.fields) {
        if (f.section && f.section !== lastSection) {
            const sh = document.createElement('div');
            sh.className = 'dsubsection';
            sh.textContent = f.section;
            rows.appendChild(sh);
        }
        lastSection = f.section ?? null;
        const masked = f.fieldType === 'concealed';
        appendFieldRow(
            rows,
            f.label,
            masked ? '•••' : (f.value ?? '—'),
            `custom:${f.id}`,
            actions,
            body,
            masked
        );
    }
}

/** 1KiB/1MiB human sizing for attachment rows. */
export function fmtAttachmentSize(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

/** Attachments section (EXT-1P-048): one row per file with a Download
 * action and a two-click Delete (no blocking dialogs in the popup).
 * Renders nothing when the listing is absent or empty — an item without
 * attachments must look identical to a pane from before this face. */
function appendAttachments(
    rows: HTMLElement,
    target: DetailTarget,
    actions: DetailActions
): void {
    if (!target.attachments?.length) return;
    // no download/delete wiring: a read-only ghost list would imply
    // actions the pane cannot run — skip the section entirely
    if (!actions.downloadAttachment && !actions.removeAttachment) return;
    const head = document.createElement('div');
    head.className = 'dsection';
    head.textContent = 'Attachments';
    rows.appendChild(head);
    for (const file of target.attachments) {
        const row = document.createElement('div');
        row.className = 'drow';
        row.dataset.attachmentId = file.id;

        const lab = document.createElement('div');
        lab.className = 'dlabel';
        lab.textContent = file.filename;
        lab.title = file.mime_type ? `${file.filename} · ${file.mime_type}` : file.filename;
        row.appendChild(lab);

        const val = document.createElement('div');
        val.className = 'dvalue';
        val.textContent = fmtAttachmentSize(file.size);
        row.appendChild(val);

        if (actions.downloadAttachment || actions.removeAttachment) {
            // the row grid is label|value|one-action; two actions need a
            // full-width sub-row (same idiom as .totp-bar)
            const acts = document.createElement('div');
            acts.className = 'drowactions';
            if (actions.downloadAttachment) {
                const dl = document.createElement('button');
                dl.className = 'action secondary';
                dl.dataset.role = 'download-attachment';
                dl.textContent = 'Download';
                dl.addEventListener('click', () => actions.downloadAttachment?.(file));
                acts.appendChild(dl);
            }
            if (actions.removeAttachment) {
                const del = document.createElement('button');
                del.className = 'action secondary';
                del.dataset.role = 'delete-attachment';
                del.textContent = 'Delete';
                let armed = false;
                del.addEventListener('click', () => {
                    if (!armed) {
                        armed = true;
                        del.textContent = 'Confirm';
                        // disarm when the pane re-renders or the user moves on
                        setTimeout(() => {
                            armed = false;
                            del.textContent = 'Delete';
                        }, 3000);
                        return;
                    }
                    actions.removeAttachment?.(file);
                });
                acts.appendChild(del);
            }
            row.appendChild(acts);
        }
        rows.appendChild(row);
    }
}

function isCardTarget(target: DetailTarget): boolean {
    if (target.card) return true;
    return (target.credentialType ?? '').toLowerCase().includes('card');
}

function isIdentityTarget(target: DetailTarget): boolean {
    if (target.identity) return true;
    return (target.credentialType ?? '').toLowerCase().includes('identity');
}

/** Identity face: profile + ID document rows, all display-only. The
 * native copy whitelist does not carry identity fields, so no row gets
 * a copy button — the pane is a deliberate, session-gated read.
 * Absent optionals are skipped (the payload omits them too); only
 * names are always present. */
function appendIdentityRows(
    rows: HTMLElement,
    target: DetailTarget,
    actions: DetailActions,
    body: HTMLElement
): void {
    const id = target.identity ?? { first_name: '', last_name: '' };
    const name = [id.first_name, id.last_name].filter(Boolean).join(' ');
    appendFieldRow(rows, 'Name', name || '—', null, actions, body);
    if (id.username) appendFieldRow(rows, 'Username', id.username, null, actions, body);
    if (id.email) appendFieldRow(rows, 'Email', id.email, null, actions, body);
    if (id.phone) appendFieldRow(rows, 'Phone', id.phone, null, actions, body);
    if (id.birthday) appendFieldRow(rows, 'Birthday', id.birthday, null, actions, body);
    // postal lines fold into one comma-separated row (no <br> plumbing)
    if (id.address) appendFieldRow(rows, 'Address', id.address.replace(/\n/g, ', '), null, actions, body);
    if (id.id_number) appendFieldRow(rows, 'ID number', id.id_number, null, actions, body);
    if (id.passport_number) appendFieldRow(rows, 'Passport', id.passport_number, null, actions, body);
    if (id.driver_license) appendFieldRow(rows, 'Driver license', id.driver_license, null, actions, body);
    if (id.tax_id) appendFieldRow(rows, 'Tax ID', id.tax_id, null, actions, body);
    if (id.organization) appendFieldRow(rows, 'Organization', id.organization, null, actions, body);
    if (id.job_title) appendFieldRow(rows, 'Job title', id.job_title, null, actions, body);
}

function isSecureNoteTarget(target: DetailTarget): boolean {
    if (target.secureNote) return true;
    const kind = (target.credentialType ?? '').toLowerCase();
    return kind === 'secure_note' || kind === 'securenote' || kind.includes('note');
}

/** Secure-note face: the encrypted body read-only, line breaks kept
 * (pre-wrap). No copy button — the native copy whitelist has no note
 * arm; a missing payload degrades to the placeholder row. */
function appendSecureNoteRows(
    rows: HTMLElement,
    target: DetailTarget,
    actions: DetailActions,
    body: HTMLElement
): void {
    const note = target.secureNote?.note;
    const row = document.createElement('div');
    row.className = 'drow';

    const lab = document.createElement('div');
    lab.className = 'dlabel';
    lab.textContent = 'Note';
    row.appendChild(lab);

    const val = document.createElement('div');
    val.className = 'dvalue note-text';
    val.textContent = note ?? '—';
    if (note) {
        val.title = note;
        // replace <br> churn: pre-wrap keeps the author's line breaks
        val.style.whiteSpace = 'pre-wrap';
        val.style.wordBreak = 'break-word';
    }
    row.appendChild(val);
    rows.appendChild(row);
}

function isApiKeyTarget(target: DetailTarget): boolean {
    if (target.apiKey) return true;
    const kind = (target.credentialType ?? '').toLowerCase();
    return kind === 'api_key' || kind === 'apikey' || kind.includes('token');
}

function isSshKeyTarget(target: DetailTarget): boolean {
    if (target.sshKey) return true;
    const kind = (target.credentialType ?? '').toLowerCase();
    return kind === 'ssh_key' || kind === 'sshkey' || kind === 'ssh';
}

/** SSH key face (EXT-1P-049): key type and fingerprint are display-only,
 * the public key copies (`ssh_public_key` — the thing you paste into
 * authorized_keys). The private key has NO row: the agent signs with it
 * in-process, and a private key must never render in a pane a page can
 * share screen with. */
function appendSshKeyRows(
    rows: HTMLElement,
    target: DetailTarget,
    actions: DetailActions,
    body: HTMLElement
): void {
    const k = target.sshKey ?? { key_type: '', public_key: '' };
    if (k.key_type) appendFieldRow(rows, 'Type', k.key_type, null, actions, body);
    if (k.fingerprint) appendFieldRow(rows, 'Fingerprint', k.fingerprint, null, actions, body);
    appendFieldRow(
        rows,
        'Public key',
        k.public_key || '—',
        k.public_key ? 'ssh_public_key' : null,
        actions,
        body
    );
}

/** API credential face: the key renders; secret/token mask to dots and
 * are copy-only (copy is a machine secret's whole use); permissions and
 * expiry are display-only. Absent optionals render no rows. */
function appendApiKeyRows(
    rows: HTMLElement,
    target: DetailTarget,
    actions: DetailActions,
    body: HTMLElement
): void {
    const k = target.apiKey ?? { api_key: '' };
    appendFieldRow(rows, 'API key', k.api_key || '—', k.api_key ? 'api_key' : null, actions, body);
    if (k.api_secret) appendFieldRow(rows, 'Secret', '••••••••', 'api_secret', actions, body, true);
    if (k.token) appendFieldRow(rows, 'Token', '••••••••', 'token', actions, body, true);
    if (k.permissions?.length) {
        appendFieldRow(rows, 'Permissions', k.permissions.join(', '), null, actions, body);
    }
    if (k.expires_at) appendFieldRow(rows, 'Expires', k.expires_at.slice(0, 10), null, actions, body);
}

/** Metadata footer (1P-style Added/Updated/Last used) at the bottom of the
 * detail pane. Date part only — sub-day precision is noise here. Rows are
 * skipped when the native side has no value (never-read items omit
 * last_used_at); the whole block is skipped when there is no detail data. */
function appendMetaFooter(body: HTMLElement, target: DetailTarget): void {
    const ts = target.timestamps;
    if (!ts) return;
    const meta = document.createElement('div');
    meta.className = 'detail-meta';
    for (const [label, value] of [
        ['Added', ts.createdAt],
        ['Updated', ts.updatedAt],
        ['Last used', ts.lastUsedAt]
    ] as Array<[string, string | undefined]>) {
        if (!value) continue;
        const line = document.createElement('div');
        const lab = document.createElement('span');
        lab.className = 'dlabel';
        lab.textContent = label;
        line.appendChild(lab);
        line.appendChild(document.createTextNode(value.slice(0, 10)));
        meta.appendChild(line);
    }
    if (meta.childElementCount > 0) body.appendChild(meta);
}

/** Card face: holder/number/expiry rows with per-field copy, a masked
 * copy-only CVV row, and descriptor rows when the payload carries them. */
function appendCardRows(rows: HTMLElement, target: DetailTarget, actions: DetailActions, body: HTMLElement): void {
    const card = target.card ?? {};
    appendFieldRow(rows, 'Cardholder', card.cardholderName ?? '—', 'cardholder_name', actions, body);
    appendFieldRow(rows, 'Card number', card.cardNumber ?? '—', 'card_number', actions, body);
    appendFieldRow(rows, 'Expiry', card.expiryDate ?? '—', 'expiry_date', actions, body);
    // CVV never renders a value: masked placeholder, copy-only, same
    // zero-knowledge treatment as the password row.
    appendFieldRow(rows, 'CVV', '•••', 'cvv', actions, body);
    if (card.bankName) appendFieldRow(rows, 'Bank', card.bankName, null, actions, body);
    if (card.cardType) appendFieldRow(rows, 'Type', card.cardType, null, actions, body);
}

function appendTotpRow(rows: HTMLElement, target: DetailTarget, actions: DetailActions): void {
    const row = document.createElement('div');
    row.className = 'drow';

    const lab = document.createElement('div');
    lab.className = 'dlabel';
    lab.textContent = '2FA';
    row.appendChild(lab);

    const val = document.createElement('div');
    val.className = 'dvalue totp';
    val.dataset.role = 'totp-slot';
    val.textContent = '—';
    row.appendChild(val);

    const btn = document.createElement('button');
    btn.className = 'action secondary';
    btn.textContent = 'Show code';
    btn.dataset.role = 'totp-load';
    btn.addEventListener('click', () => {
        void loadTotpInto(val, actions);
        btn.disabled = true;
    });
    row.appendChild(btn);
    rows.appendChild(row);
}

async function loadTotpInto(slot: HTMLElement, actions: DetailActions): Promise<void> {
    const myToken = totpToken;
    const res = await actions.loadTotp();
    if (myToken !== totpToken) return; // superseded by another render
    if ('error' in res) {
        slot.textContent = 'unavailable';
        announce(slot, `2FA unavailable – ${res.error}`, true);
        return;
    }
    slot.textContent = groupCode(res.code);

    const bar = document.createElement('div');
    bar.className = 'totp-bar';
    const fill = document.createElement('div');
    fill.className = 'totp-fill';
    bar.appendChild(fill);
    const parent = slot.parentElement;
    if (parent) parent.appendChild(bar);

    let remaining = res.remainingSeconds;
    const period = res.period;
    const paint = () => {
        fill.style.width = `${Math.max(0, Math.min(100, (remaining / period) * 100))}%`;
        announce(slot, `2FA code shown · ${remaining}s left`, false);
    };
    paint();

    // one ticker per detail view: at expiry it refetches IN PLACE and the
    // same interval keeps ticking with the fresh window
    if (totpTimer !== null) clearInterval(totpTimer);
    totpTimer = setInterval(() => {
        remaining--;
        if (remaining <= 0) {
            void (async () => {
                const fresh = await actions.loadTotp();
                if (myToken !== totpToken) return;
                if ('error' in fresh) {
                    announce(slot, `2FA refresh failed – ${fresh.error}`, true);
                    return;
                }
                slot.textContent = groupCode(fresh.code);
                remaining = fresh.remainingSeconds;
                paint();
            })();
            return;
        }
        paint();
    }, 1000);
}

async function doCopy(role: CopyRole, actions: DetailActions, body: HTMLElement, label: string): Promise<void> {
    const res = await actions.copyField(role);
    if (!res.ok) {
        announce(body, `Copy failed – ${res.error ?? 'unknown error'}`, true);
        return;
    }
    if (res.clearAfterSeconds && res.clearAfterSeconds > 0) {
        startClearNote(res.clearAfterSeconds, body);
    } else {
        stopClearNote();
        announce(body, `Copied ${label.toLowerCase()}`, false);
    }
}

/** Copy feedback with a visible countdown while the clipboard holds the secret. */
function startClearNote(seconds: number, body: HTMLElement): void {
    stopClearNote();
    const myToken = clearNoteToken;
    let left = seconds;
    const paint = () => announce(body, `Copied · clipboard clears in ${left}s`, false);
    paint();
    clearNoteTimer = setInterval(() => {
        if (myToken !== clearNoteToken) return;
        left--;
        if (left <= 0) {
            stopClearNote();
            announce(body, 'Clipboard cleared', false);
            return;
        }
        paint();
    }, 1000);
}

function stopClearNote(): void {
    if (clearNoteTimer !== null) {
        clearInterval(clearNoteTimer);
        clearNoteTimer = null;
    }
    clearNoteToken++;
}

function announce(scope: HTMLElement, message: string, isError: boolean): void {
    const root = scope.closest('.detail-body') ?? scope;
    const status = root.querySelector<HTMLElement>('[data-role="status"]');
    if (!status) return;
    status.textContent = message;
    status.classList.toggle('err', isError);
}

function glyphFor(target: DetailTarget): string {
    const type = (target.credentialType ?? '').toLowerCase();
    if (type.includes('totp') || type.includes('otp')) return 'T';
    if (type.includes('card')) return 'C';
    return 'L';
}
