import { generatePassword, saveCredential, createItem } from "../nativeBridge.js";
import { extractOrigin, buildNewItemRequest } from "../newItemForm.js";
import { buildNoteCreateRequest } from "../noteForm.js";
import { buildCardCreateRequest } from "../cardForm.js";
import { buildIdentityCreateRequest } from "../identityForm.js";
import { buildApiKeyCreateRequest } from "../apiKeyForm.js";
import type { setupSuggestions } from "./suggestions.js";

export function setupNewItem(
    { detailPaneEl, hideEditPane, getActiveTabOrigin, setCloudStatus, initCloudVault, refreshAutofill }: {
        detailPaneEl: HTMLElement | null;
        hideEditPane: () => void;
        getActiveTabOrigin: ReturnType<typeof setupSuggestions>["getActiveTabOrigin"];
        setCloudStatus: (text: string) => void;
        initCloudVault: () => Promise<void>;
        refreshAutofill: () => Promise<void>;
    }
) {
    // ============ New login item (topbar "+", 1Password-style) ============
    // Creates through the existing save_credential command — the same zero-new-
    // protocol path the content save bar uses (user gesture required, origin
    // scoped). Pure request shaping lives in newItemForm.ts; the native side
    // patches url/username onto the fresh item and refuses non-web origins.

    const newItemButton = document.getElementById('newItemBtn') as HTMLButtonElement | null;

    const newItemPaneEl = document.getElementById('newItemPane');

    const niNameInput = document.getElementById('niName') as HTMLInputElement | null;

    const niUsernameInput = document.getElementById('niUsername') as HTMLInputElement | null;

    const niPasswordInput = document.getElementById('niPassword') as HTMLInputElement | null;

    const niGenerateButton = document.getElementById('niGenerate') as HTMLButtonElement | null;

    const niOriginInput = document.getElementById('niOrigin') as HTMLInputElement | null;

    const niSubmitButton = document.getElementById('niSubmit') as HTMLButtonElement | null;

    const niCancelButton = document.getElementById('niCancel') as HTMLButtonElement | null;

    const niStatusEl = document.getElementById('niStatus');

    let newItemOrigin: string | null = null;

    // Item kind picker (EXT-1P-052, bridge protocol v10): the "+" pane creates
    // logins via save_credential and secure notes/cards via create_item — one
    // pane, per-kind field groups, the kind picked once at create time.
    const niKindLoginButton = document.getElementById('niKindLogin') as HTMLButtonElement | null;

    const niKindNoteButton = document.getElementById('niKindNote') as HTMLButtonElement | null;

    const niKindCardButton = document.getElementById('niKindCard') as HTMLButtonElement | null;

    const niKindIdentityButton = document.getElementById('niKindIdentity') as HTMLButtonElement | null;

    const niIdentityFields = document.getElementById('niIdentityFields');

    const niFirstNameInput = document.getElementById('niFirstName') as HTMLInputElement | null;

    const niLastNameInput = document.getElementById('niLastName') as HTMLInputElement | null;

    const niIdentityUsernameInput = document.getElementById('niIdentityUsername') as HTMLInputElement | null;

    const niEmailInput = document.getElementById('niEmail') as HTMLInputElement | null;

    const niPhoneInput = document.getElementById('niPhone') as HTMLInputElement | null;

    const niBirthdayInput = document.getElementById('niBirthday') as HTMLInputElement | null;

    const niAddressInput = document.getElementById('niAddress') as HTMLTextAreaElement | null;

    const niIdNumberInput = document.getElementById('niIdNumber') as HTMLInputElement | null;

    const niPassportNumberInput = document.getElementById('niPassportNumber') as HTMLInputElement | null;

    const niDriverLicenseInput = document.getElementById('niDriverLicense') as HTMLInputElement | null;

    const niTaxIdInput = document.getElementById('niTaxId') as HTMLInputElement | null;

    const niOrganizationInput = document.getElementById('niOrganization') as HTMLInputElement | null;

    const niJobTitleInput = document.getElementById('niJobTitle') as HTMLInputElement | null;

    const niApiKeyFields = document.getElementById('niApiKeyFields');

    const niApiKeyInput = document.getElementById('niApiKey') as HTMLInputElement | null;

    const niApiSecretInput = document.getElementById('niApiSecret') as HTMLInputElement | null;

    const niApiTokenInput = document.getElementById('niApiToken') as HTMLInputElement | null;

    const niApiPermissionsInput = document.getElementById('niApiPermissions') as HTMLInputElement | null;

    const niApiExpiresInput = document.getElementById('niApiExpires') as HTMLInputElement | null;

    const niLoginFields = document.getElementById('niLoginFields');

    const niNoteFields = document.getElementById('niNoteFields');

    const niNoteInput = document.getElementById('niNote') as HTMLTextAreaElement | null;

    const niCardFields = document.getElementById('niCardFields');

    const niCardNumberInput = document.getElementById('niCardNumber') as HTMLInputElement | null;

    const niCardholderInput = document.getElementById('niCardholder') as HTMLInputElement | null;

    const niExpiryInput = document.getElementById('niExpiry') as HTMLInputElement | null;

    const niCvvInput = document.getElementById('niCvv') as HTMLInputElement | null;

    const niBankInput = document.getElementById('niBank') as HTMLInputElement | null;

    const niCardTypeInput = document.getElementById('niCardType') as HTMLInputElement | null;

    const titleNewItemEl = document.getElementById('titleNewItem');

    type NewItemKind = 'login' | 'secure_note' | 'bank_card' | 'identity' | 'api_key';

    let newItemKind: NewItemKind = 'login';

    const NEW_ITEM_KINDS: { kind: NewItemKind; button: HTMLButtonElement | null }[] = [
        { kind: 'login', button: niKindLoginButton },
        { kind: 'secure_note', button: niKindNoteButton },
        { kind: 'bank_card', button: niKindCardButton },
        { kind: 'identity', button: niKindIdentityButton },
        { kind: 'api_key', button: document.getElementById('niKindApiKey') as HTMLButtonElement | null }
    ];

    const NEW_ITEM_TITLES: Record<NewItemKind, { key: string; fallback: string }> = {
        login: { key: 'popupNewItemTitle', fallback: 'New login item' },
        secure_note: { key: 'popupNewItemTitleNote', fallback: 'New secure note' },
        bank_card: { key: 'popupNewItemTitleCard', fallback: 'New card' },
        identity: { key: 'popupNewItemTitleIdentity', fallback: 'New identity' },
        api_key: { key: 'popupNewItemTitleApiKey', fallback: 'New API key' }
    };

    function setNewItemKind(kind: NewItemKind) {
        newItemKind = kind;
        if (niLoginFields) niLoginFields.hidden = kind !== 'login';
        if (niNoteFields) niNoteFields.hidden = kind !== 'secure_note';
        if (niCardFields) niCardFields.hidden = kind !== 'bank_card';
        if (niIdentityFields) niIdentityFields.hidden = kind !== 'identity';
        if (niApiKeyFields) niApiKeyFields.hidden = kind !== 'api_key';
        for (const { kind: k, button } of NEW_ITEM_KINDS) {
            button?.setAttribute('aria-pressed', k === kind ? 'true' : 'false');
        }
        const title = NEW_ITEM_TITLES[kind];
        if (titleNewItemEl) {
            titleNewItemEl.textContent = chrome.i18n?.getMessage?.(title.key) || title.fallback;
        }
    }

    for (const { kind, button } of NEW_ITEM_KINDS) {
        button?.addEventListener('click', () => setNewItemKind(kind));
    }

    function setNewItemStatus(text: string) {
        if (niStatusEl) niStatusEl.textContent = text;
    }

    /** The form and the detail pane are mutually exclusive views of pane-right. */
    function setNewItemOpen(open: boolean) {
        if (!newItemPaneEl) return;
        newItemPaneEl.hidden = !open;
        newItemButton?.setAttribute('aria-pressed', open ? 'true' : 'false');
        if (detailPaneEl) detailPaneEl.hidden = open;
        if (!open) {
            if (niNameInput) niNameInput.value = '';
            if (niUsernameInput) niUsernameInput.value = '';
            if (niPasswordInput) niPasswordInput.value = '';
            if (niNoteInput) niNoteInput.value = '';
            if (niCardNumberInput) niCardNumberInput.value = '';
            if (niCardholderInput) niCardholderInput.value = '';
            if (niExpiryInput) niExpiryInput.value = '';
            if (niCvvInput) niCvvInput.value = '';
            if (niBankInput) niBankInput.value = '';
            if (niCardTypeInput) niCardTypeInput.value = '';
            for (const el of [niFirstNameInput, niLastNameInput, niIdentityUsernameInput, niEmailInput, niPhoneInput, niBirthdayInput, niAddressInput, niIdNumberInput, niPassportNumberInput, niDriverLicenseInput, niTaxIdInput, niOrganizationInput, niJobTitleInput]) {
                if (el) el.value = '';
            }
            for (const el of [niApiKeyInput, niApiSecretInput, niApiTokenInput, niApiPermissionsInput, niApiExpiresInput]) {
                if (el) el.value = '';
            }
            setNewItemStatus('');
        }
    }

    /** Open the form and resolve the save target from the active tab. */
    async function openNewItemPane() {
        setNewItemOpen(true);
        hideEditPane();
        setNewItemKind('login');
        if (niOriginInput) niOriginInput.value = '…';
        niSubmitButton?.toggleAttribute('disabled', true);
        const active = await getActiveTabOrigin().catch(() => null);
        newItemOrigin = active ? extractOrigin(active.origin) : null;
        if (niOriginInput) niOriginInput.value = newItemOrigin ?? '—';
        niSubmitButton?.toggleAttribute('disabled', !newItemOrigin);
        if (!newItemOrigin) {
            setNewItemStatus('Open a normal http(s) page — the item is saved for that site.');
        }
    }

    if (newItemButton) {
        newItemButton.addEventListener('click', () => {
            if (newItemPaneEl?.hidden) void openNewItemPane();
            else setNewItemOpen(false);
        });
    }

    niCancelButton?.addEventListener('click', () => setNewItemOpen(false));

    niGenerateButton?.addEventListener('click', async () => {
        if (!niPasswordInput) return;
        const response = await generatePassword({ length: 20 })
            .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
        if (response?.ok && response.payload?.password) {
            niPasswordInput.value = response.payload.password;
            setNewItemStatus('');
        } else {
            setNewItemStatus(`Error: ${response?.error ?? 'generation failed'}`);
        }
    });

    niSubmitButton?.addEventListener('click', async () => {
        // Structured kinds go through create_item (EXT-1P-052): no site
        // binding, the kind rides the payload variant. Logins keep
        // save_credential.
        if (newItemKind !== 'login') {
            const shaped =
                newItemKind === 'secure_note'
                    ? buildNoteCreateRequest(niNameInput?.value ?? '', niNoteInput?.value ?? '')
                    : newItemKind === 'bank_card'
                      ? buildCardCreateRequest(niNameInput?.value ?? '', {
                            cardNumber: niCardNumberInput?.value ?? '',
                            cardholderName: niCardholderInput?.value ?? '',
                            expiryDate: niExpiryInput?.value ?? '',
                            cvv: niCvvInput?.value ?? '',
                            bankName: niBankInput?.value ?? '',
                            cardType: niCardTypeInput?.value ?? ''
                        })
                      : newItemKind === 'identity'
                        ? buildIdentityCreateRequest(niNameInput?.value ?? '', {
                              firstName: niFirstNameInput?.value ?? '',
                              lastName: niLastNameInput?.value ?? '',
                              username: niIdentityUsernameInput?.value ?? '',
                              email: niEmailInput?.value ?? '',
                              phone: niPhoneInput?.value ?? '',
                              birthday: niBirthdayInput?.value ?? '',
                              address: niAddressInput?.value ?? '',
                              idNumber: niIdNumberInput?.value ?? '',
                              passportNumber: niPassportNumberInput?.value ?? '',
                              driverLicense: niDriverLicenseInput?.value ?? '',
                              taxId: niTaxIdInput?.value ?? '',
                              organization: niOrganizationInput?.value ?? '',
                              jobTitle: niJobTitleInput?.value ?? ''
                          })
                        : buildApiKeyCreateRequest(niNameInput?.value ?? '', {
                              apiKey: niApiKeyInput?.value ?? '',
                              apiSecret: niApiSecretInput?.value ?? '',
                              token: niApiTokenInput?.value ?? '',
                              permissions: niApiPermissionsInput?.value ?? '',
                              expiresAt: niApiExpiresInput?.value ?? ''
                          });
            if (!shaped.ok) {
                setNewItemStatus(shaped.error);
                return;
            }
            niSubmitButton?.toggleAttribute('disabled', true);
            setNewItemStatus('Saving…');
            const resp = await createItem(shaped.request)
                .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
            niSubmitButton?.toggleAttribute('disabled', false);
            if (resp?.ok && resp.payload?.item_id) {
                setNewItemOpen(false);
                setCloudStatus(`Saved "${resp.payload.name}" — pull to refresh`);
                void initCloudVault();
                void refreshAutofill();
            } else {
                setNewItemStatus(`Error: ${resp?.error ?? 'save failed'}`);
            }
            return;
        }
        const shaped = buildNewItemRequest({
            name: niNameInput?.value ?? '',
            username: niUsernameInput?.value ?? '',
            password: niPasswordInput?.value ?? '',
        }, newItemOrigin);
        if (!shaped.ok) {
            setNewItemStatus(shaped.error);
            return;
        }
        niSubmitButton?.toggleAttribute('disabled', true);
        setNewItemStatus('Saving…');
        const resp = await saveCredential(shaped.request)
            .catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
        niSubmitButton?.toggleAttribute('disabled', false);
        if (resp?.ok && resp.payload?.item_id) {
            setNewItemOpen(false);
            setCloudStatus(`Saved "${resp.payload.name}" — pull to refresh`);
            void initCloudVault();
            void refreshAutofill();
        } else {
            setNewItemStatus(`Error: ${resp?.error ?? 'save failed'}`);
        }
    });

    function hideNewItemForm(): void {
        if (newItemPaneEl) newItemPaneEl.hidden = true;
    }

    return { setNewItemOpen, hideNewItemForm };
}
