import { updateItem, type UpdateItemRequest } from "../nativeBridge.js";
import { type DetailTarget } from "../popupDetail.js";
import { shapeEdit, type EditPrefill } from "../editForm.js";
import { buildNoteEditRequest, noteData, type NoteEditPrefill } from "../noteForm.js";
import { buildCardEditRequest, type CardEditPrefill, type CardFields } from "../cardForm.js";
import { buildIdentityEditRequest, type IdentityEditPrefill, type IdentityFields } from "../identityForm.js";
import { buildApiKeyEditRequest, type ApiKeyEditPrefill } from "../apiKeyForm.js";
import { buildSshKeyEditRequest, type SshKeyEditPrefill, type SshKeyFields } from "../sshKeyForm.js";
import { type CloudListItem } from "../cloudSync.js";

export function setupEditItem(
    { detailPaneEl, hideNewItemForm, setCloudStatus, initCloudVault, refreshAutofill, openVaultDetail }: {
        detailPaneEl: HTMLElement | null;
        hideNewItemForm: () => void;
        setCloudStatus: (text: string) => void;
        initCloudVault: () => Promise<void>;
        refreshAutofill: () => Promise<void>;
        openVaultDetail: (item: CloudListItem) => Promise<void>;
    }
) {
    /** Close the edit pane and drop its pending state: a hidden pane must not
     * keep a live edit target around — any later reveal (or stray state read)
     * would look like an edit of a row the user has since navigated away from. */
    function hideEditPane() {
        if (!editPaneEl) return;
        editPaneEl.hidden = true;
        editTargetId = null;
        editItem = null;
        editMode = 'login';
        editNotePrefill = { title: '', note: '' };
        editCardPrefill = { title: '', cardNumber: '', cardholderName: '', expiryDate: '', cvv: '', bankName: '', cardType: '' };
        editIdentityPrefill = {
            title: '', firstName: '', lastName: '', username: '', email: '', phone: '', birthday: '',
            address: '', idNumber: '', passportNumber: '', driverLicense: '', taxId: '',
            organization: '', jobTitle: ''
        };
        editApiKeyPrefill = { title: '', apiKey: '', apiSecret: '', token: '', permissions: '', expiresAt: '', expiresWire: '' };
        editSshKeyPrefill = { title: '', publicKey: '', keyType: '' };
        if (eiNameInput) eiNameInput.value = '';
        if (eiUsernameInput) eiUsernameInput.value = '';
        if (eiPasswordInput) eiPasswordInput.value = '';
        if (eiUrlInput) eiUrlInput.value = '';
        if (eiNoteInput) eiNoteInput.value = '';
        if (eiCardNumberInput) eiCardNumberInput.value = '';
        if (eiCardholderInput) eiCardholderInput.value = '';
        if (eiExpiryInput) eiExpiryInput.value = '';
        if (eiCvvInput) eiCvvInput.value = '';
        if (eiBankInput) eiBankInput.value = '';
        if (eiCardTypeInput) eiCardTypeInput.value = '';
        for (const el of [eiFirstNameInput, eiLastNameInput, eiIdentityUsernameInput, eiEmailInput, eiPhoneInput, eiBirthdayInput, eiAddressInput, eiIdNumberInput, eiPassportNumberInput, eiDriverLicenseInput, eiTaxIdInput, eiOrganizationInput, eiJobTitleInput]) {
            if (el) el.value = '';
        }
        for (const el of [eiApiKeyInput, eiApiSecretInput, eiApiTokenInput, eiApiPermissionsInput, eiApiExpiresInput]) {
            if (el) el.value = '';
        }
        if (eiSshPublicKeyInput) eiSshPublicKeyInput.value = '';
        if (eiSshKeyTypeInput) eiSshKeyTypeInput.value = '';
        if (eiLoginFields) eiLoginFields.hidden = false;
        if (eiNoteFields) eiNoteFields.hidden = true;
        if (eiCardFields) eiCardFields.hidden = true;
        if (eiIdentityFields) eiIdentityFields.hidden = true;
        if (eiApiKeyFields) eiApiKeyFields.hidden = true;
        if (eiSshKeyFields) eiSshKeyFields.hidden = true;
        setEditStatus('');
    }

    // ============ Edit item (EXT-1P-051, bridge protocol v9) ============
    // Full-field edit of one existing item through update_item. This pane is
    // the login-kind face (name/username/url + password rotation); the native
    // command is kind-agnostic. The password field starts empty and the popup
    // never holds the current password, so "leave blank to keep" is the only
    // mode — stricter than 1Password's in-place reveal-edit.

    const editPaneEl = document.getElementById('editItemPane');

    const eiNameInput = document.getElementById('eiName') as HTMLInputElement | null;

    const eiUsernameInput = document.getElementById('eiUsername') as HTMLInputElement | null;

    const eiPasswordInput = document.getElementById('eiPassword') as HTMLInputElement | null;

    const eiUrlInput = document.getElementById('eiUrl') as HTMLInputElement | null;

    const eiSubmitButton = document.getElementById('eiSubmit') as HTMLButtonElement | null;

    const eiCancelButton = document.getElementById('eiCancel') as HTMLButtonElement | null;

    const eiStatusEl = document.getElementById('eiStatus');

    const eiLoginFields = document.getElementById('eiLoginFields');

    const eiNoteFields = document.getElementById('eiNoteFields');

    const eiNoteInput = document.getElementById('eiNote') as HTMLTextAreaElement | null;

    const eiCardFields = document.getElementById('eiCardFields');

    const eiCardNumberInput = document.getElementById('eiCardNumber') as HTMLInputElement | null;

    const eiCardholderInput = document.getElementById('eiCardholder') as HTMLInputElement | null;

    const eiExpiryInput = document.getElementById('eiExpiry') as HTMLInputElement | null;

    const eiCvvInput = document.getElementById('eiCvv') as HTMLInputElement | null;

    const eiBankInput = document.getElementById('eiBank') as HTMLInputElement | null;

    const eiCardTypeInput = document.getElementById('eiCardType') as HTMLInputElement | null;

    const eiIdentityFields = document.getElementById('eiIdentityFields');

    const eiFirstNameInput = document.getElementById('eiFirstName') as HTMLInputElement | null;

    const eiLastNameInput = document.getElementById('eiLastName') as HTMLInputElement | null;

    const eiIdentityUsernameInput = document.getElementById('eiIdentityUsername') as HTMLInputElement | null;

    const eiEmailInput = document.getElementById('eiEmail') as HTMLInputElement | null;

    const eiPhoneInput = document.getElementById('eiPhone') as HTMLInputElement | null;

    const eiBirthdayInput = document.getElementById('eiBirthday') as HTMLInputElement | null;

    const eiAddressInput = document.getElementById('eiAddress') as HTMLTextAreaElement | null;

    const eiIdNumberInput = document.getElementById('eiIdNumber') as HTMLInputElement | null;

    const eiPassportNumberInput = document.getElementById('eiPassportNumber') as HTMLInputElement | null;

    const eiDriverLicenseInput = document.getElementById('eiDriverLicense') as HTMLInputElement | null;

    const eiTaxIdInput = document.getElementById('eiTaxId') as HTMLInputElement | null;

    const eiOrganizationInput = document.getElementById('eiOrganization') as HTMLInputElement | null;

    const eiJobTitleInput = document.getElementById('eiJobTitle') as HTMLInputElement | null;

    const eiApiKeyFields = document.getElementById('eiApiKeyFields');

    const eiApiKeyInput = document.getElementById('eiApiKey') as HTMLInputElement | null;

    const eiApiSecretInput = document.getElementById('eiApiSecret') as HTMLInputElement | null;

    const eiApiTokenInput = document.getElementById('eiApiToken') as HTMLInputElement | null;

    const eiApiPermissionsInput = document.getElementById('eiApiPermissions') as HTMLInputElement | null;

    const eiApiExpiresInput = document.getElementById('eiApiExpires') as HTMLInputElement | null;

    const eiSshKeyFields = document.getElementById('eiSshKeyFields');

    const eiSshPublicKeyInput = document.getElementById('eiSshPublicKey') as HTMLTextAreaElement | null;

    const eiSshKeyTypeInput = document.getElementById('eiSshKeyType') as HTMLInputElement | null;

    let editTargetId: string | null = null;

    /** Kept so a successful save can re-render the detail face from the state
     * it just wrote (the list itself refreshes via initCloudVault). */
    let editItem: CloudListItem | null = null;

    /** The stored values the pane was prefilled with — the diff baseline, so
     * untouched fields stay out of the request (present ⇒ replace). */
    let editPrefill: EditPrefill = { title: '', username: '', url: '' };

    /** Which face the edit pane shows: login fields, the secure-note body, or
     * the card record (the pane is one set of inputs reused across kinds, mode
     * picked when the detail face's Edit button opens it). */
    let editMode: 'login' | 'secure_note' | 'bank_card' | 'identity' | 'api_key' | 'ssh_key' = 'login';

    /** Note-mode diff baseline (title + note body as stored). */
    let editNotePrefill: NoteEditPrefill = { title: '', note: '' };

    /** Card-mode diff baseline (the five visible fields as stored; the popup
     * never holds the CVV, so its baseline stays blank = keep). */
    let editCardPrefill: CardEditPrefill = {
        title: '',
        cardNumber: '',
        cardholderName: '',
        expiryDate: '',
        cvv: '',
        bankName: '',
        cardType: ''
    };

    /** SSH-key-mode diff baseline (public material only — the private half
     * never transits the popup, 049). */
    let editSshKeyPrefill: SshKeyEditPrefill = { title: '', publicKey: '', keyType: '' };

    /** API-key-mode diff baseline (full prefill from the detail face; the
     * key value itself shows there — copy is the api key's use). */
    let editApiKeyPrefill: ApiKeyEditPrefill = {
        title: '',
        apiKey: '',
        apiSecret: '',
        token: '',
        permissions: '',
        expiresAt: '',
        expiresWire: ''
    };

    /** Identity-mode diff baseline (the full record — every field shows in
     * the detail face, so the prefill is complete and blank means clear). */
    let editIdentityPrefill: IdentityEditPrefill = {
        title: '',
        firstName: '',
        lastName: '',
        username: '',
        email: '',
        phone: '',
        birthday: '',
        address: '',
        idNumber: '',
        passportNumber: '',
        driverLicense: '',
        taxId: '',
        organization: '',
        jobTitle: ''
    };

    function setEditStatus(text: string) {
        if (eiStatusEl) eiStatusEl.textContent = text;
    }

    /** The edit pane, the new-item pane and the detail pane are mutually
     * exclusive views of pane-right. */
    function setEditOpen(open: boolean) {
        if (!editPaneEl) return;
        if (!open) {
            hideEditPane();
        } else {
            editPaneEl.hidden = false;
        }
        if (detailPaneEl) detailPaneEl.hidden = open;
    }

    /** Open the edit pane prefilled from the detail face. Login kinds show the
     * username/password/url fields; secure notes (opts.noteBody) swap them for
     * the note textarea; cards (opts.card) swap them for the six-field record
     * (cvv blank — the popup can't read it). The url uses the stored value
     * verbatim — target.url is origin-truncated for copy/totp scoping, and
     * prefilling that truncated form would silently rewrite every untouched
     * url on save. */
    function openEditPane(
        item: CloudListItem,
        target: DetailTarget,
        opts?: { noteBody?: string; card?: CardFields; identity?: IdentityFields; apiKey?: ApiKeyEditPrefill; sshKey?: SshKeyFields }
    ) {
        if (!editPaneEl) return;
        const noteMode = opts?.noteBody !== undefined;
        const cardMode = !noteMode && opts?.card !== undefined;
        const identityMode = !noteMode && !cardMode && opts?.identity !== undefined;
        const apiKeyMode = !noteMode && !cardMode && !identityMode && opts?.apiKey !== undefined;
        const sshKeyMode =
            !noteMode && !cardMode && !identityMode && !apiKeyMode && opts?.sshKey !== undefined;
        editTargetId = item.item_id;
        editItem = item;
        editMode = noteMode
            ? 'secure_note'
            : cardMode
              ? 'bank_card'
              : identityMode
                ? 'identity'
                : apiKeyMode
                  ? 'api_key'
                  : sshKeyMode
                    ? 'ssh_key'
                    : 'login';
        if (eiNameInput) eiNameInput.value = target.title ?? '';
        if (eiUsernameInput) eiUsernameInput.value = target.subtitle ?? '';
        if (eiUrlInput) eiUrlInput.value = item.meta?.url ?? '';
        if (eiPasswordInput) eiPasswordInput.value = '';
        if (eiNoteInput) eiNoteInput.value = opts?.noteBody ?? '';
        if (eiCardNumberInput) eiCardNumberInput.value = opts?.card?.cardNumber ?? '';
        if (eiCardholderInput) eiCardholderInput.value = opts?.card?.cardholderName ?? '';
        if (eiExpiryInput) eiExpiryInput.value = opts?.card?.expiryDate ?? '';
        if (eiCvvInput) eiCvvInput.value = '';
        if (eiBankInput) eiBankInput.value = opts?.card?.bankName ?? '';
        if (eiCardTypeInput) eiCardTypeInput.value = opts?.card?.cardType ?? '';
        if (eiFirstNameInput) eiFirstNameInput.value = opts?.identity?.firstName ?? '';
        if (eiLastNameInput) eiLastNameInput.value = opts?.identity?.lastName ?? '';
        if (eiIdentityUsernameInput) eiIdentityUsernameInput.value = opts?.identity?.username ?? '';
        if (eiEmailInput) eiEmailInput.value = opts?.identity?.email ?? '';
        if (eiPhoneInput) eiPhoneInput.value = opts?.identity?.phone ?? '';
        if (eiBirthdayInput) eiBirthdayInput.value = opts?.identity?.birthday ?? '';
        if (eiAddressInput) eiAddressInput.value = opts?.identity?.address ?? '';
        if (eiIdNumberInput) eiIdNumberInput.value = opts?.identity?.idNumber ?? '';
        if (eiPassportNumberInput) eiPassportNumberInput.value = opts?.identity?.passportNumber ?? '';
        if (eiDriverLicenseInput) eiDriverLicenseInput.value = opts?.identity?.driverLicense ?? '';
        if (eiTaxIdInput) eiTaxIdInput.value = opts?.identity?.taxId ?? '';
        if (eiOrganizationInput) eiOrganizationInput.value = opts?.identity?.organization ?? '';
        if (eiJobTitleInput) eiJobTitleInput.value = opts?.identity?.jobTitle ?? '';
        if (eiApiKeyInput) eiApiKeyInput.value = opts?.apiKey?.apiKey ?? '';
        if (eiApiSecretInput) eiApiSecretInput.value = opts?.apiKey?.apiSecret ?? '';
        if (eiApiTokenInput) eiApiTokenInput.value = opts?.apiKey?.token ?? '';
        if (eiApiPermissionsInput) eiApiPermissionsInput.value = opts?.apiKey?.permissions ?? '';
        if (eiApiExpiresInput) eiApiExpiresInput.value = opts?.apiKey?.expiresAt ?? '';
        if (eiSshPublicKeyInput) eiSshPublicKeyInput.value = opts?.sshKey?.publicKey ?? '';
        if (eiSshKeyTypeInput) eiSshKeyTypeInput.value = opts?.sshKey?.keyType ?? '';
        if (eiLoginFields) eiLoginFields.hidden = noteMode || cardMode || identityMode || apiKeyMode || sshKeyMode;
        if (eiNoteFields) eiNoteFields.hidden = !noteMode;
        if (eiCardFields) eiCardFields.hidden = !cardMode;
        if (eiIdentityFields) eiIdentityFields.hidden = !identityMode;
        if (eiApiKeyFields) eiApiKeyFields.hidden = !apiKeyMode;
        if (eiSshKeyFields) eiSshKeyFields.hidden = !sshKeyMode;
        editPrefill = {
            title: eiNameInput?.value ?? '',
            username: eiUsernameInput?.value ?? '',
            url: eiUrlInput?.value ?? ''
        };
        editNotePrefill = { title: eiNameInput?.value ?? '', note: opts?.noteBody ?? '' };
        editCardPrefill = {
            title: eiNameInput?.value ?? '',
            cardNumber: opts?.card?.cardNumber ?? '',
            cardholderName: opts?.card?.cardholderName ?? '',
            expiryDate: opts?.card?.expiryDate ?? '',
            cvv: '',
            bankName: opts?.card?.bankName ?? '',
            cardType: opts?.card?.cardType ?? ''
        };
        editIdentityPrefill = {
            title: eiNameInput?.value ?? '',
            firstName: opts?.identity?.firstName ?? '',
            lastName: opts?.identity?.lastName ?? '',
            username: opts?.identity?.username ?? '',
            email: opts?.identity?.email ?? '',
            phone: opts?.identity?.phone ?? '',
            birthday: opts?.identity?.birthday ?? '',
            address: opts?.identity?.address ?? '',
            idNumber: opts?.identity?.idNumber ?? '',
            passportNumber: opts?.identity?.passportNumber ?? '',
            driverLicense: opts?.identity?.driverLicense ?? '',
            taxId: opts?.identity?.taxId ?? '',
            organization: opts?.identity?.organization ?? '',
            jobTitle: opts?.identity?.jobTitle ?? ''
        };
        editApiKeyPrefill = {
            title: eiNameInput?.value ?? '',
            apiKey: opts?.apiKey?.apiKey ?? '',
            apiSecret: opts?.apiKey?.apiSecret ?? '',
            token: opts?.apiKey?.token ?? '',
            permissions: opts?.apiKey?.permissions ?? '',
            expiresAt: opts?.apiKey?.expiresAt ?? '',
            expiresWire: opts?.apiKey?.expiresWire ?? ''
        };
        editSshKeyPrefill = {
            title: eiNameInput?.value ?? '',
            publicKey: opts?.sshKey?.publicKey ?? '',
            keyType: opts?.sshKey?.keyType ?? ''
        };
        setEditStatus('');
        hideNewItemForm();
        editPaneEl.hidden = false;
        if (detailPaneEl) detailPaneEl.hidden = true;
    }

    eiCancelButton?.addEventListener('click', () => setEditOpen(false));

    eiSubmitButton?.addEventListener('click', async () => {
        if (!editTargetId) return;
        // Card mode (EXT-1P-052): the six-field record rides the data block
        // full-replace; a blank cvv means "keep the stored one" natively (the
        // popup can't read it — copy path only).
        if (editMode === 'bank_card') {
            const shaped = buildCardEditRequest(editCardPrefill, eiNameInput?.value ?? '', {
                cardNumber: eiCardNumberInput?.value ?? '',
                cardholderName: eiCardholderInput?.value ?? '',
                expiryDate: eiExpiryInput?.value ?? '',
                cvv: eiCvvInput?.value ?? '',
                bankName: eiBankInput?.value ?? '',
                cardType: eiCardTypeInput?.value ?? ''
            });
            if (!shaped.ok) {
                setEditStatus(`Error: ${shaped.error}`);
                return;
            }
            if (!shaped.changed) {
                setEditStatus('No changes to save');
                return;
            }
            const extras: UpdateItemRequest = {
                item_id: editTargetId,
                user_gesture: true,
                ...(shaped.title !== undefined ? { title: shaped.title } : {}),
                ...(shaped.data !== undefined ? { data: shaped.data } : {})
            };
            eiSubmitButton?.toggleAttribute('disabled', true);
            setEditStatus('Saving…');
            const resp = await updateItem(extras)
                .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
            eiSubmitButton?.toggleAttribute('disabled', false);
            if (resp?.ok && resp.payload?.item_id) {
                const saved = editItem;
                if (saved?.meta && shaped.title !== undefined) saved.meta.name = shaped.title;
                setEditOpen(false);
                setCloudStatus('Saved — pull to refresh');
                void initCloudVault();
                void refreshAutofill();
                if (saved) void openVaultDetail(saved);
            } else {
                setEditStatus(`Error: ${resp?.error ?? 'edit failed'}`);
            }
            return;
        }
        // SSH-key mode (EXT-1P-052): public material only — the data block
        // always sends private_key '' / passphrase null, which the native
        // side reads as keep (049: that material never transits the popup).
        if (editMode === 'ssh_key') {
            const shaped = buildSshKeyEditRequest(editSshKeyPrefill, eiNameInput?.value ?? '', {
                publicKey: eiSshPublicKeyInput?.value ?? '',
                keyType: eiSshKeyTypeInput?.value ?? ''
            });
            if (!shaped.ok) {
                setEditStatus(`Error: ${shaped.error}`);
                return;
            }
            if (!shaped.changed) {
                setEditStatus('No changes to save');
                return;
            }
            const extras: UpdateItemRequest = {
                item_id: editTargetId,
                user_gesture: true,
                ...(shaped.title !== undefined ? { title: shaped.title } : {}),
                ...(shaped.data !== undefined ? { data: shaped.data } : {})
            };
            eiSubmitButton?.toggleAttribute('disabled', true);
            setEditStatus('Saving…');
            const resp = await updateItem(extras)
                .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
            eiSubmitButton?.toggleAttribute('disabled', false);
            if (resp?.ok && resp.payload?.item_id) {
                const saved = editItem;
                if (saved?.meta && shaped.title !== undefined) saved.meta.name = shaped.title;
                setEditOpen(false);
                setCloudStatus('Saved — pull to refresh');
                void initCloudVault();
                void refreshAutofill();
                if (saved) void openVaultDetail(saved);
            } else {
                setEditStatus(`Error: ${resp?.error ?? 'edit failed'}`);
            }
            return;
        }
        // API-key mode (EXT-1P-052): full prefill (the key value shows in the
        // detail face — copy is its use), blank means clear; expires travels
        // as a date that rewrites at midnight UTC.
        if (editMode === 'api_key') {
            const shaped = buildApiKeyEditRequest(editApiKeyPrefill, eiNameInput?.value ?? '', {
                apiKey: eiApiKeyInput?.value ?? '',
                apiSecret: eiApiSecretInput?.value ?? '',
                token: eiApiTokenInput?.value ?? '',
                permissions: eiApiPermissionsInput?.value ?? '',
                expiresAt: eiApiExpiresInput?.value ?? ''
            });
            if (!shaped.ok) {
                setEditStatus(`Error: ${shaped.error}`);
                return;
            }
            if (!shaped.changed) {
                setEditStatus('No changes to save');
                return;
            }
            const extras: UpdateItemRequest = {
                item_id: editTargetId,
                user_gesture: true,
                ...(shaped.title !== undefined ? { title: shaped.title } : {}),
                ...(shaped.data !== undefined ? { data: shaped.data } : {})
            };
            eiSubmitButton?.toggleAttribute('disabled', true);
            setEditStatus('Saving…');
            const resp = await updateItem(extras)
                .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
            eiSubmitButton?.toggleAttribute('disabled', false);
            if (resp?.ok && resp.payload?.item_id) {
                const saved = editItem;
                if (saved?.meta && shaped.title !== undefined) saved.meta.name = shaped.title;
                setEditOpen(false);
                setCloudStatus('Saved — pull to refresh');
                void initCloudVault();
                void refreshAutofill();
                if (saved) void openVaultDetail(saved);
            } else {
                setEditStatus(`Error: ${resp?.error ?? 'edit failed'}`);
            }
            return;
        }
        // Identity mode (EXT-1P-052): full prefill, so the diff is exact —
        // blank means clear (no concealed fields, unlike the card's cvv).
        if (editMode === 'identity') {
            const shaped = buildIdentityEditRequest(editIdentityPrefill, eiNameInput?.value ?? '', {
                firstName: eiFirstNameInput?.value ?? '',
                lastName: eiLastNameInput?.value ?? '',
                username: eiIdentityUsernameInput?.value ?? '',
                email: eiEmailInput?.value ?? '',
                phone: eiPhoneInput?.value ?? '',
                birthday: eiBirthdayInput?.value ?? '',
                address: eiAddressInput?.value ?? '',
                idNumber: eiIdNumberInput?.value ?? '',
                passportNumber: eiPassportNumberInput?.value ?? '',
                driverLicense: eiDriverLicenseInput?.value ?? '',
                taxId: eiTaxIdInput?.value ?? '',
                organization: eiOrganizationInput?.value ?? '',
                jobTitle: eiJobTitleInput?.value ?? ''
            });
            if (!shaped.ok) {
                setEditStatus(`Error: ${shaped.error}`);
                return;
            }
            if (!shaped.changed) {
                setEditStatus('No changes to save');
                return;
            }
            const extras: UpdateItemRequest = {
                item_id: editTargetId,
                user_gesture: true,
                ...(shaped.title !== undefined ? { title: shaped.title } : {}),
                ...(shaped.data !== undefined ? { data: shaped.data } : {})
            };
            eiSubmitButton?.toggleAttribute('disabled', true);
            setEditStatus('Saving…');
            const resp = await updateItem(extras)
                .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
            eiSubmitButton?.toggleAttribute('disabled', false);
            if (resp?.ok && resp.payload?.item_id) {
                const saved = editItem;
                if (saved?.meta && shaped.title !== undefined) saved.meta.name = shaped.title;
                setEditOpen(false);
                setCloudStatus('Saved — pull to refresh');
                void initCloudVault();
                void refreshAutofill();
                if (saved) void openVaultDetail(saved);
            } else {
                setEditStatus(`Error: ${resp?.error ?? 'edit failed'}`);
            }
            return;
        }
        // Note mode (EXT-1P-052): diffed title + data blocks through
        // update_item — the kind itself can never change.
        if (editMode === 'secure_note') {
            const shaped = buildNoteEditRequest(
                editNotePrefill,
                eiNameInput?.value ?? '',
                eiNoteInput?.value ?? ''
            );
            if (!shaped.ok) {
                setEditStatus(`Error: ${shaped.error}`);
                return;
            }
            if (!shaped.changed) {
                setEditStatus('No changes to save');
                return;
            }
            const extras: UpdateItemRequest = {
                item_id: editTargetId,
                user_gesture: true,
                ...(shaped.title !== undefined ? { title: shaped.title } : {}),
                ...(shaped.note !== undefined ? { data: noteData(shaped.note) } : {})
            };
            eiSubmitButton?.toggleAttribute('disabled', true);
            setEditStatus('Saving…');
            const resp = await updateItem(extras)
                .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
            eiSubmitButton?.toggleAttribute('disabled', false);
            if (resp?.ok && resp.payload?.item_id) {
                const saved = editItem;
                if (saved?.meta && shaped.title !== undefined) saved.meta.name = shaped.title;
                setEditOpen(false);
                setCloudStatus('Saved — pull to refresh');
                void initCloudVault();
                void refreshAutofill();
                if (saved) void openVaultDetail(saved);
            } else {
                setEditStatus(`Error: ${resp?.error ?? 'edit failed'}`);
            }
            return;
        }
        const shaped = shapeEdit(editPrefill, {
            title: eiNameInput?.value ?? '',
            username: eiUsernameInput?.value ?? '',
            password: eiPasswordInput?.value ?? '',
            url: eiUrlInput?.value ?? ''
        });
        if (!shaped.ok) {
            setEditStatus(`Error: ${shaped.error}`);
            return;
        }
        const extras: UpdateItemRequest = {
            item_id: editTargetId,
            user_gesture: true,
            ...shaped.request
        };
        eiSubmitButton?.toggleAttribute('disabled', true);
        setEditStatus('Saving…');
        const resp = await updateItem(extras)
            .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
        eiSubmitButton?.toggleAttribute('disabled', false);
        if (resp?.ok && resp.payload?.item_id) {
            // Apply what was stored to the snapshot before the pane close
            // clears it, so the detail re-render shows the saved values (the
            // background list pull refreshes the rest of the list).
            const saved = editItem;
            if (saved?.meta) {
                if (shaped.applied.title !== undefined) saved.meta.name = shaped.applied.title;
                if (shaped.applied.username !== undefined) saved.meta.username = shaped.applied.username;
                if (shaped.applied.url !== undefined) saved.meta.url = shaped.applied.url;
            }
            setEditOpen(false);
            setCloudStatus('Saved — pull to refresh');
            void initCloudVault();
            void refreshAutofill();
            if (saved) void openVaultDetail(saved);
        } else {
            setEditStatus(`Error: ${resp?.error ?? 'edit failed'}`);
        }
    });

    return { openEditPane, hideEditPane };
}
