/**
 * Detail-pane tests (jsdom): row construction, copy outcome wiring, live
 * 2FA countdown with fake timers, and ticker cleanup on re-render.
 */

import { renderDetail, clearTotpTicker, groupCode, type DetailActions, type DetailTarget } from './popupDetail.js';

function makeTarget(overrides: Partial<DetailTarget> = {}): DetailTarget {
    return {
        itemId: 'it-1',
        title: 'GitHub',
        subtitle: 'octo@example.com',
        credentialType: 'password',
        url: 'https://github.com',
        source: 'vault',
        ...overrides
    };
}

function makeActions(overrides: Partial<DetailActions> = {}): DetailActions {
    return {
        copyField: jest.fn().mockResolvedValue({ ok: true }),
        loadTotp: jest.fn().mockResolvedValue({ code: '123456', remainingSeconds: 30, period: 30 }),
        ...overrides
    };
}

async function flush(): Promise<void> {
    await Promise.resolve();
    await Promise.resolve();
}

describe('groupCode', () => {
    it('groups a 6-digit code in threes', () => {
        expect(groupCode('123456')).toBe('123 456');
    });

    it('balances an 8-digit code into two fours', () => {
        expect(groupCode('12345678')).toBe('1234 5678');
    });

    it('strips existing spaces before regrouping', () => {
        expect(groupCode('12 3456')).toBe('123 456');
    });

    it('leaves short codes alone', () => {
        expect(groupCode('1234')).toBe('1234');
    });
});

describe('renderDetail', () => {
    beforeEach(() => {
        document.body.innerHTML = '';
        jest.clearAllMocks();
    });

    it('builds header and field rows', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(root, makeTarget(), makeActions());

        expect(root.querySelector('.detail-head .t')?.textContent).toBe('GitHub');
        expect(root.querySelector('.detail-head .s')?.textContent).toBe('octo@example.com');
        expect(root.querySelector('.detail-head .chip')?.textContent).toBe('password');

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Username', 'Password', '2FA']);

        const password = root.querySelectorAll('.drow .dvalue')[1] as HTMLElement;
        expect(password.classList.contains('dots')).toBe(true);
        expect(password.textContent).toContain('•');
    });

    it('shows the fill button only when a fill action is provided', () => {
        const withFill = document.createElement('div');
        document.body.appendChild(withFill);
        renderDetail(withFill, makeTarget({ source: 'suggestion' }), makeActions({ fill: () => {}, fillLabel: 'Fill login' }));
        expect(withFill.querySelector('button.action:not(.secondary)')?.textContent).toBe('Fill login');

        const withoutFill = document.createElement('div');
        document.body.appendChild(withoutFill);
        renderDetail(withoutFill, makeTarget(), makeActions());
        expect(withoutFill.querySelector('button.action:not(.secondary)')).toBeNull();
    });

    it('shows the edit button only when an edit action is provided and wires its click', () => {
        const withEdit = document.createElement('div');
        document.body.appendChild(withEdit);
        const edit = jest.fn();
        renderDetail(withEdit, makeTarget(), makeActions({ edit }));
        const btn = withEdit.querySelector('[data-role="edit-item"]') as HTMLButtonElement;
        expect(btn).not.toBeNull();
        expect(btn.textContent).toBe('Edit');
        btn.click();
        expect(edit).toHaveBeenCalledTimes(1);

        const withoutEdit = document.createElement('div');
        document.body.appendChild(withoutEdit);
        renderDetail(withoutEdit, makeTarget(), makeActions());
        expect(withoutEdit.querySelector('[data-role="edit-item"]')).toBeNull();
    });

    it('wires the copy button to copyField and announces success', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const actions = makeActions({ copyField: jest.fn().mockResolvedValue({ ok: true }) });
        renderDetail(root, makeTarget(), actions);

        const copyPassword = Array.from(root.querySelectorAll('.drow button')).find(
            (b) => b.closest('.drow')?.querySelector('.dlabel')?.textContent === 'Password'
        ) as HTMLButtonElement;
        copyPassword.click();
        await flush();

        expect(actions.copyField).toHaveBeenCalledWith('password');
        const status = root.querySelector('[data-role="status"]') as HTMLElement;
        expect(status.textContent).toBe('Copied password');
        expect(status.classList.contains('err')).toBe(false);
    });

    it('announces copy failures with the error class', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const actions = makeActions({
            copyField: jest.fn().mockResolvedValue({ ok: false, error: 'bridge not connected' })
        });
        renderDetail(root, makeTarget(), actions);

        const copyUsername = Array.from(root.querySelectorAll('.drow button')).find(
            (b) => b.closest('.drow')?.querySelector('.dlabel')?.textContent === 'Username'
        ) as HTMLButtonElement;
        copyUsername.click();
        await flush();

        const status = root.querySelector('[data-role="status"]') as HTMLElement;
        expect(status.textContent).toContain('bridge not connected');
        expect(status.classList.contains('err')).toBe(true);
    });

    it('keeps the password value masked even when a username is present', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(root, makeTarget(), makeActions());
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent ?? '');
        expect(values.some((v) => v.includes('octo@example.com') && v.includes('••••'))).toBe(false);
        expect(values[1]).toBe('••••••••');
    });

    it('renders card rows with values and no login rows for a card target', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({
                title: 'Personal card',
                subtitle: undefined,
                credentialType: 'bank_card',
                url: undefined,
                card: {
                    cardNumber: '4111 1111 1111 1111',
                    cardholderName: 'ALICE SMITH',
                    expiryDate: '12/29',
                    bankName: 'Example Bank',
                    cardType: 'visa'
                }
            }),
            makeActions()
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Cardholder', 'Card number', 'Expiry', 'CVV', 'Bank', 'Type']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values).toEqual(['ALICE SMITH', '4111 1111 1111 1111', '12/29', '•••', 'Example Bank', 'visa']);
    });

    it('keeps the CVV masked and copy-only, and degrades to placeholders without card data', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const copyField = jest.fn().mockResolvedValue({ ok: true, clearAfterSeconds: 12 });
        renderDetail(
            root,
            makeTarget({ credentialType: 'bank_card', subtitle: undefined, url: undefined }),
            makeActions({ copyField })
        );

        // kind alone flips the face even before get_item_detail answers
        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Cardholder', 'Card number', 'Expiry', 'CVV']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values).toEqual(['—', '—', '—', '•••']);
        const cvv = root.querySelectorAll('.drow .dvalue')[3] as HTMLElement;
        expect(cvv.classList.contains('dots')).toBe(true);

        // every card row carries a copy action wired with its field name
        const copyButtons = Array.from(root.querySelectorAll('.drow button')).map((b) => b.textContent);
        expect(copyButtons).toEqual(['Copy', 'Copy', 'Copy', 'Copy']);
        (root.querySelectorAll('.drow button')[3] as HTMLButtonElement).click();
        await flush();
        expect(copyField).toHaveBeenCalledWith('cvv');
    });

    it('login items keep the username/password/2FA face (no card rows)', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(root, makeTarget(), makeActions());
        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Username', 'Password', '2FA']);
    });

    it('renders the identity face with profile and ID document rows, all display-only', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({
                title: 'Passport profile',
                subtitle: undefined,
                credentialType: 'identity',
                url: undefined,
                identity: {
                    first_name: 'Alice',
                    last_name: 'Smith',
                    username: 'asmith',
                    email: 'alice@example.com',
                    phone: '+1 555 0100',
                    birthday: '1990-01-31',
                    address: '1 Main St\nSpringfield',
                    id_number: 'ID-000-111-222',
                    passport_number: 'P1234567',
                    driver_license: 'D-98765',
                    tax_id: 'TX-555',
                    organization: 'Example Corp',
                    job_title: 'Engineer'
                }
            }),
            makeActions()
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual([
            'Name', 'Username', 'Email', 'Phone', 'Birthday', 'Address',
            'ID number', 'Passport', 'Driver license', 'Tax ID', 'Organization', 'Job title'
        ]);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values[0]).toBe('Alice Smith');
        expect(values[5]).toBe('1 Main St, Springfield');
        expect(values[7]).toBe('P1234567');
        // ID documents render but carry no copy role: no row has a button
        const buttons = Array.from(root.querySelectorAll('.drow button'));
        expect(buttons).toEqual([]);
    });

    it('identity kind alone flips the face, and absent optionals render no rows', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({ credentialType: 'identity', subtitle: undefined, url: undefined }),
            makeActions()
        );

        // names are always present; every other row is skipped
        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Name']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values).toEqual(['—']);
    });

    it('renders the secure-note face with the body read-only and no copy buttons', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({
                title: 'Recovery codes',
                subtitle: undefined,
                credentialType: 'secure_note',
                url: undefined,
                secureNote: { note: 'Bank: 4321\nSafe: Xy-99\nKeep offline' }
            }),
            makeActions()
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Note']);
        const value = root.querySelector('.drow .dvalue') as HTMLElement;
        expect(value.textContent).toBe('Bank: 4321\nSafe: Xy-99\nKeep offline');
        // line breaks survive: pre-wrap on the body
        expect(value.style.whiteSpace).toBe('pre-wrap');
        // display-only: no copy actions anywhere
        expect(Array.from(root.querySelectorAll('.drow button'))).toEqual([]);
    });

    it('note kind alone flips the face and degrades to a placeholder without payload', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({ credentialType: 'secure_note', subtitle: undefined, url: undefined }),
            makeActions()
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Note']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values).toEqual(['—']);
    });

    it('renders the api-key face: key visible, secret/token masked copy-only, meta display-only', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const copyField = jest.fn().mockResolvedValue({ ok: true, clearAfterSeconds: 12 });
        renderDetail(
            root,
            makeTarget({
                title: 'CI deploy key',
                subtitle: undefined,
                credentialType: 'api_key',
                url: undefined,
                apiKey: {
                    api_key: 'ak_live_9f8e7d6c',
                    api_secret: 'sk_shadow_42',
                    token: 'tok_cli_7',
                    permissions: ['read:vault', 'write:items'],
                    expires_at: '2027-01-15T08:00:00+00:00'
                }
            }),
            makeActions({ copyField })
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['API key', 'Secret', 'Token', 'Permissions', 'Expires']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values[0]).toBe('ak_live_9f8e7d6c');
        expect(values[1]).toBe('••••••••');
        expect(values[3]).toBe('read:vault, write:items');
        expect(values[4]).toBe('2027-01-15');
        // secret/token mask to dots (same zero-knowledge treatment as passwords)
        const secret = root.querySelectorAll('.drow .dvalue')[1] as HTMLElement;
        const token = root.querySelectorAll('.drow .dvalue')[2] as HTMLElement;
        expect(secret.classList.contains('dots')).toBe(true);
        expect(token.classList.contains('dots')).toBe(true);
        // copy buttons ride key/secret/token only; secret copies via its role
        const copyButtons = Array.from(root.querySelectorAll('.drow button'));
        expect(copyButtons.map((b) => b.closest('.drow')?.querySelector('.dlabel')?.textContent)).toEqual([
            'API key', 'Secret', 'Token'
        ]);
        (copyButtons[1] as HTMLButtonElement).click();
        await flush();
        expect(copyField).toHaveBeenCalledWith('api_secret');
    });

    it('api-key kind alone flips the face and degrades to a placeholder', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({ credentialType: 'api_key', subtitle: undefined, url: undefined }),
            makeActions()
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['API key']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values).toEqual(['—']);
    });

    it('renders the ssh-key face: public material copy-only, no private-key row', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const copyField = jest.fn().mockResolvedValue({ ok: true, clearAfterSeconds: 12 });
        renderDetail(
            root,
            makeTarget({
                title: 'Build server',
                subtitle: undefined,
                credentialType: 'ssh_key',
                url: undefined,
                sshKey: {
                    key_type: 'ed25519',
                    public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB7Q4samplekeymaterial',
                    fingerprint: 'SHA256:Kx9dTl3ABcWjVdPV8uRCFm1edhCLcxOEdRWlcgWhWtk'
                }
            }),
            makeActions({ copyField })
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Type', 'Fingerprint', 'Public key']);
        // the private half never renders — this face carries public material only
        expect(root.textContent).not.toContain('Private');
        // copy rides the public-key row alone, via the ssh_public_key role
        const copyButtons = Array.from(root.querySelectorAll('.drow button'));
        expect(copyButtons.map((b) => b.closest('.drow')?.querySelector('.dlabel')?.textContent)).toEqual([
            'Public key'
        ]);
        (copyButtons[0] as HTMLButtonElement).click();
        await flush();
        expect(copyField).toHaveBeenCalledWith('ssh_public_key');
    });

    it('ssh-key kind alone flips the face and degrades to a placeholder without payload', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({ credentialType: 'ssh_key', subtitle: undefined, url: undefined }),
            makeActions()
        );

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Public key']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values).toEqual(['—']);
    });
});

describe('renderDetail attachments section', () => {
    beforeEach(() => {
        document.body.innerHTML = '';
        jest.clearAllMocks();
    });

    it('renders one row per file with size and download/delete actions', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const downloadAttachment = jest.fn();
        const removeAttachment = jest.fn();
        renderDetail(
            root,
            makeTarget({
                title: 'Note with file',
                subtitle: undefined,
                url: undefined,
                attachments: [
                    { id: 'at-1', filename: 'contract.pdf', mime_type: 'application/pdf', size: 2048, is_encrypted: true },
                    { id: 'at-2', filename: 'tiny.txt', size: 9 }
                ]
            }),
            makeActions({ downloadAttachment, removeAttachment })
        );

        const head = root.querySelector('.dsection');
        expect(head?.textContent).toBe('Attachments');
        const rows = Array.from(root.querySelectorAll<HTMLElement>('.drow')).filter(
            (r) => r.dataset.attachmentId
        );
        expect(rows.map((r) => r.dataset.attachmentId)).toEqual(['at-1', 'at-2']);
        const values = rows.map((r) => r.querySelector('.dvalue')?.textContent);
        expect(values).toEqual(['2 KB', '9 B']);
        // download fires with the file object
        (rows[0].querySelector('[data-role="download-attachment"]') as HTMLButtonElement).click();
        expect(downloadAttachment).toHaveBeenCalledWith(expect.objectContaining({ id: 'at-1' }));
        // delete is two-click: labeled up front, arm first ("Confirm"),
        // fire on the second
        const del = rows[1].querySelector('[data-role="delete-attachment"]') as HTMLButtonElement;
        expect(del.textContent).toBe('Delete');
        del.click();
        expect(removeAttachment).not.toHaveBeenCalled();
        expect(del.textContent).toBe('Confirm');
        del.click();
        expect(removeAttachment).toHaveBeenCalledWith(expect.objectContaining({ id: 'at-2' }));
    });

    it('renders no section without attachments or without actions', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({ subtitle: undefined, url: undefined }),
            makeActions()
        );
        expect(Array.from(root.querySelectorAll('.dsection')).map((s) => s.textContent)).not.toContain('Attachments');

        const root2 = document.createElement('div');
        document.body.appendChild(root2);
        renderDetail(
            root2,
            makeTarget({
                subtitle: undefined,
                url: undefined,
                attachments: [{ id: 'at-9', filename: 'x.bin', size: 10 }]
            }),
            makeActions()
        );
        // listing present but no actions wired: the section stays hidden
        // (a read-only ghost list would imply downloads that cannot run)
        expect(Array.from(root2.querySelectorAll('.dsection')).map((s) => s.textContent)).not.toContain('Attachments');
    });
});

describe('renderDetail metadata footer', () => {
    beforeEach(() => {
        document.body.innerHTML = '';
        jest.clearAllMocks();
    });

    it('shows Added/Updated/Last used with the date part only', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({
                timestamps: {
                    createdAt: '2026-11-01T08:30:00Z',
                    updatedAt: '2026-11-28T21:05:12.450Z',
                    lastUsedAt: '2026-11-29T06:12:44Z'
                }
            }),
            makeActions()
        );

        const meta = root.querySelector('.detail-meta') as HTMLElement;
        expect(meta).not.toBeNull();
        const lines = Array.from(meta.querySelectorAll('div')).map((el) => el.textContent);
        expect(lines).toEqual(['Added2026-11-01', 'Updated2026-11-28', 'Last used2026-11-29']);
    });

    it('omits the Last used line and the whole block when absent', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({ timestamps: { createdAt: '2026-11-01T08:30:00Z', updatedAt: '2026-11-28T21:05:12Z' } }),
            makeActions()
        );
        const lines = Array.from(root.querySelectorAll('.detail-meta div')).map((el) => el.textContent);
        expect(lines).toEqual(['Added2026-11-01', 'Updated2026-11-28']);

        const bare = document.createElement('div');
        document.body.appendChild(bare);
        renderDetail(bare, makeTarget(), makeActions());
        expect(bare.querySelector('.detail-meta')).toBeNull();
    });
});

describe('renderDetail custom fields', () => {
    beforeEach(() => {
        document.body.innerHTML = '';
        jest.clearAllMocks();
    });

    it('renders a Custom Fields section with grouped rows and per-field copy', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const copyField = jest.fn().mockResolvedValue({ ok: true, clearAfterSeconds: 20 });
        renderDetail(
            root,
            makeTarget({
                fields: [
                    { id: 'f-text', label: 'Recovery email', value: 'rec@example.com', fieldType: 'text' },
                    { id: 'f-secret', label: 'Backup code', fieldType: 'concealed', section: 'Recovery' },
                    { id: 'f-date', label: 'Rotated', value: '2026-11-01', fieldType: 'date', section: 'Recovery' }
                ]
            }),
            makeActions({ copyField })
        );

        expect(root.querySelector('.dsection')?.textContent).toBe('Custom Fields');
        // one section header, inserted before its first field
        expect(Array.from(root.querySelectorAll('.dsubsection')).map((el) => el.textContent)).toEqual(['Recovery']);

        const labels = Array.from(root.querySelectorAll('.drow .dlabel')).map((el) => el.textContent);
        expect(labels).toEqual(['Username', 'Password', '2FA', 'Recovery email', 'Backup code', 'Rotated']);
        const values = Array.from(root.querySelectorAll('.drow .dvalue')).map((el) => el.textContent);
        expect(values).toEqual(['octo@example.com', '••••••••', '—', 'rec@example.com', '•••', '2026-11-01']);

        // concealed row is masked and copy-only, addressed via custom:<id>
        const backup = root.querySelectorAll('.drow')[4] as HTMLElement;
        expect(backup.querySelector('.dvalue')?.classList.contains('dots')).toBe(true);
        (backup.querySelector('button') as HTMLButtonElement).click();
        await flush();
        expect(copyField).toHaveBeenCalledWith('custom:f-secret');
    });

    it('shows no Custom Fields section when the item has none', () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(root, makeTarget(), makeActions());
        expect(root.querySelector('.dsection')).toBeNull();
        expect(root.querySelector('.dsubsection')).toBeNull();
    });
});

describe('renderDetail favorite star', () => {
    beforeEach(() => {
        document.body.innerHTML = '';
        jest.clearAllMocks();
    });

    it('renders a pressed star that flips after the native write answers', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        let favorite = false;
        renderDetail(
            root,
            makeTarget({ isFavorite: false }),
            makeActions({
                toggleFavorite: jest.fn(async () => {
                    favorite = true;
                    return true;
                })
            })
        );

        const star = root.querySelector('[data-role="fav-toggle"]') as HTMLButtonElement;
        expect(star).not.toBeNull();
        expect(star.textContent).toBe('☆');
        expect(star.getAttribute('aria-pressed')).toBe('false');

        star.click();
        await flush();
        expect(star.textContent).toBe('★');
        expect(star.getAttribute('aria-pressed')).toBe('true');
    });

    it('keeps the glyph when the native write fails (null outcome)', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        renderDetail(
            root,
            makeTarget({ isFavorite: true }),
            makeActions({ toggleFavorite: jest.fn(async () => null) })
        );
        const star = root.querySelector('[data-role="fav-toggle"]') as HTMLButtonElement;
        star.click();
        await flush();
        expect(star.textContent).toBe('★');
        expect(star.disabled).toBe(false);
    });

    it('renders no star when the flag or the action is missing', () => {
        const noFlag = document.createElement('div');
        document.body.appendChild(noFlag);
        renderDetail(noFlag, makeTarget(), makeActions({ toggleFavorite: async () => true }));
        expect(noFlag.querySelector('[data-role="fav-toggle"]')).toBeNull();

        const noAction = document.createElement('div');
        document.body.appendChild(noAction);
        renderDetail(noAction, makeTarget({ isFavorite: true }), makeActions());
        expect(noAction.querySelector('[data-role="fav-toggle"]')).toBeNull();
    });
});

describe('renderDetail 2FA ticker', () => {
    beforeEach(() => {
        document.body.innerHTML = '';
        jest.useFakeTimers();
        jest.clearAllMocks();
    });

    afterEach(() => {
        clearTotpTicker();
        jest.useRealTimers();
    });

    async function showCode(root: HTMLElement, actions: DetailActions): Promise<HTMLElement> {
        renderDetail(root, makeTarget(), actions);
        const loadBtn = root.querySelector('[data-role="totp-load"]') as HTMLButtonElement;
        loadBtn.click();
        await flush();
        return root.querySelector('[data-role="totp-slot"]') as HTMLElement;
    }

    it('renders the grouped code after load', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const slot = await showCode(root, makeActions());
        expect(slot.textContent).toBe('123 456');
        expect(slot.parentElement?.querySelector('.totp-bar')).not.toBeNull();
    });

    it('counts down and refreshes at expiry', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const loadTotp = jest.fn()
            .mockResolvedValueOnce({ code: '111111', remainingSeconds: 2, period: 30 })
            .mockResolvedValueOnce({ code: '222222', remainingSeconds: 30, period: 30 });
        const slot = await showCode(root, makeActions({ loadTotp }));

        jest.advanceTimersByTime(1000);
        expect(slot.textContent).toBe('111 111'); // 1s left, still first code

        jest.advanceTimersByTime(1000); // hits zero -> reload
        await flush();
        expect(loadTotp).toHaveBeenCalledTimes(2);
        expect(slot.textContent).toBe('222 222');
    });

    it('clearTotpTicker stops the countdown and drops stale loads', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const loadTotp = jest.fn().mockResolvedValue({ code: '999999', remainingSeconds: 5, period: 30 });
        await showCode(root, makeActions({ loadTotp }));
        expect(loadTotp).toHaveBeenCalledTimes(1);

        clearTotpTicker();
        jest.advanceTimersByTime(60000);
        await flush();
        expect(loadTotp).toHaveBeenCalledTimes(1); // no refresh after clear
    });

    it('shows an error inline when the load fails', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const slot = await showCode(root, makeActions({
            loadTotp: jest.fn().mockResolvedValue({ error: 'no totp secret' })
        }));
        expect(slot.textContent).toBe('unavailable');
        const status = root.querySelector('[data-role="status"]') as HTMLElement;
        expect(status.textContent).toContain('no totp secret');
    });
});

describe('renderDetail clipboard clear countdown', () => {
    beforeEach(() => {
        document.body.innerHTML = '';
        jest.useFakeTimers();
        jest.clearAllMocks();
    });

    afterEach(() => {
        clearTotpTicker();
        jest.useRealTimers();
    });

    it('counts down to clipboard clear and reports it', async () => {
        const root = document.createElement('div');
        document.body.appendChild(root);
        const actions = makeActions({
            copyField: jest.fn().mockResolvedValue({ ok: true, clearAfterSeconds: 2 })
        });
        renderDetail(root, makeTarget(), actions);
        const copyPassword = Array.from(root.querySelectorAll('.drow button')).find(
            (b) => b.closest('.drow')?.querySelector('.dlabel')?.textContent === 'Password'
        ) as HTMLButtonElement;
        copyPassword.click();
        await flush();

        const status = root.querySelector('[data-role="status"]') as HTMLElement;
        expect(status.textContent).toContain('clears in 2s');

        jest.advanceTimersByTime(1000);
        expect(status.textContent).toContain('clears in 1s');

        jest.advanceTimersByTime(1000);
        expect(status.textContent).toBe('Clipboard cleared');
    });
});
