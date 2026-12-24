/**
 * Popup HTML localization: Chrome substitutes __MSG_x__ placeholders in
 * manifest.json and CSS files only — in HTML pages they render as literal
 * `__MSG_...__` text (verified in a real Chromium on 2026-11-28). Shipping
 * markup therefore carries the en catalog strings as static defaults, and
 * this module overwrites them with the active-locale strings at init via
 * chrome.i18n.getMessage. Pure logic lives here so the contract can be
 * tested against the real popup.html (see popupI18n.test.ts).
 */

export interface PopupI18nEntry {
    /** element id in public/popup.html */
    id: string;
    key: string;
    /** when set, write to this attribute instead of textContent */
    attr?: string;
}

/** Every localized spot in popup.html, keyed by element id. */
export const POPUP_I18N: PopupI18nEntry[] = [
    { id: 'status', key: 'popupBridgeNotContacted' },
    { id: 'status', key: 'popupBridgeStatusTitle', attr: 'title' },
    { id: 'accountStatus', key: 'popupUnknown' },
    { id: 'accountStatus', key: 'popupAccountStatusTitle', attr: 'title' },
    { id: 'themeBtn', key: 'popupThemeToggleTitle', attr: 'title' },
    { id: 'themeBtn', key: 'popupThemeToggleTitle', attr: 'aria-label' },
    { id: 'searchInput', key: 'popupSearchPlaceholder', attr: 'placeholder' },
    { id: 'titleForThisSite', key: 'popupForThisSite' },
    { id: 'autofillStatus', key: 'popupSuggestionsUnavailable' },
    { id: 'titleVault', key: 'popupVault' },
    { id: 'cloudStatus', key: 'popupNotConnected' },
    { id: 'filterEmpty', key: 'popupFilterEmpty' },
    { id: 'titleWatchtower', key: 'popupWatchtower' },
    { id: 'titleTrash', key: 'popupTrashTitle' },
    { id: 'trashStatus', key: 'popupTrashStatusTitle', attr: 'title' },
    { id: 'trashRefresh', key: 'popupTrashRefresh' },
    { id: 'titleGenerator', key: 'popupGenerator' },
    { id: 'genModeSeg', key: 'popupGenModeLabel', attr: 'aria-label' },
    { id: 'genModeChars', key: 'popupModeCharactersTitle', attr: 'title' },
    { id: 'genModeChars', key: 'popupModeCharacters' },
    { id: 'genModeWords', key: 'popupModePassphraseTitle', attr: 'title' },
    { id: 'genModeWords', key: 'popupModePassphrase' },
    { id: 'labelLength', key: 'popupLength' },
    { id: 'labelWords', key: 'popupWords' },
    { id: 'labelPronounceable', key: 'popupPronounceable' },
    { id: 'genGenerate', key: 'popupGenerate' },
    { id: 'genCopy', key: 'popupGenCopyTitle', attr: 'title' },
    { id: 'genCopy', key: 'popupGenCopy' },
    { id: 'genFill', key: 'popupGenFillTitle', attr: 'title' },
    { id: 'genFill', key: 'popupGenFill' },
    { id: 'genHistoryClear', key: 'popupGenHistoryClear' },
    { id: 'autolockLabel', key: 'popupAutolockLabel' },
    { id: 'detailEmpty', key: 'popupDetailEmpty' },
    { id: 'inlineMenuOnFocusLabel', key: 'popupInlineMenuOnFocus' },
    { id: 'inlineMenuNote', key: 'popupInlineMenuNote' },
    { id: 'newItemBtn', key: 'popupNewItemBtnTitle', attr: 'title' },
    { id: 'newItemBtn', key: 'popupNewItemBtnTitle', attr: 'aria-label' },
    { id: 'niKindSeg', key: 'popupNewKindLabel', attr: 'aria-label' },
    { id: 'niKindLogin', key: 'popupNewKindLogin', attr: 'title' },
    { id: 'niKindLogin', key: 'popupNewKindLogin' },
    { id: 'niKindNote', key: 'popupNewKindNote', attr: 'title' },
    { id: 'niKindNote', key: 'popupNewKindNote' },
    { id: 'niKindCard', key: 'popupNewKindCard', attr: 'title' },
    { id: 'niKindCard', key: 'popupNewKindCard' },
    { id: 'titleNewItem', key: 'popupNewItemTitle' },
    { id: 'labelNiName', key: 'popupNewItemName' },
    { id: 'labelNiUsername', key: 'popupNewItemUsername' },
    { id: 'labelNiPassword', key: 'popupNewItemPassword' },
    { id: 'labelNiOrigin', key: 'popupNewItemSiteLabel' },
    { id: 'labelNiNote', key: 'popupNoteLabel' },
    { id: 'labelNiCardNumber', key: 'popupCardNumber' },
    { id: 'labelNiCardholder', key: 'popupCardholder' },
    { id: 'labelNiExpiry', key: 'popupCardExpiry' },
    { id: 'labelNiCvv', key: 'popupCardCvv' },
    { id: 'labelNiBank', key: 'popupCardBank' },
    { id: 'labelNiCardType', key: 'popupCardType' },
    { id: 'niKindIdentity', key: 'popupNewKindIdentity', attr: 'title' },
    { id: 'niKindIdentity', key: 'popupNewKindIdentity' },
    { id: 'labelNiFirstName', key: 'popupIdentityFirstName' },
    { id: 'labelNiLastName', key: 'popupIdentityLastName' },
    { id: 'labelNiIdentityUsername', key: 'popupIdentityUsername' },
    { id: 'labelNiEmail', key: 'popupIdentityEmail' },
    { id: 'labelNiPhone', key: 'popupIdentityPhone' },
    { id: 'labelNiBirthday', key: 'popupIdentityBirthday' },
    { id: 'labelNiAddress', key: 'popupIdentityAddress' },
    { id: 'labelNiIdNumber', key: 'popupIdentityIdNumber' },
    { id: 'labelNiPassportNumber', key: 'popupIdentityPassport' },
    { id: 'labelNiDriverLicense', key: 'popupIdentityDriverLicense' },
    { id: 'labelNiTaxId', key: 'popupIdentityTaxId' },
    { id: 'labelNiOrganization', key: 'popupIdentityOrganization' },
    { id: 'labelNiJobTitle', key: 'popupIdentityJobTitle' },
    { id: 'labelEiFirstName', key: 'popupIdentityFirstName' },
    { id: 'labelEiLastName', key: 'popupIdentityLastName' },
    { id: 'labelEiIdentityUsername', key: 'popupIdentityUsername' },
    { id: 'labelEiEmail', key: 'popupIdentityEmail' },
    { id: 'labelEiPhone', key: 'popupIdentityPhone' },
    { id: 'labelEiBirthday', key: 'popupIdentityBirthday' },
    { id: 'labelEiAddress', key: 'popupIdentityAddress' },
    { id: 'labelEiIdNumber', key: 'popupIdentityIdNumber' },
    { id: 'labelEiPassportNumber', key: 'popupIdentityPassport' },
    { id: 'labelEiDriverLicense', key: 'popupIdentityDriverLicense' },
    { id: 'labelEiTaxId', key: 'popupIdentityTaxId' },
    { id: 'labelEiOrganization', key: 'popupIdentityOrganization' },
    { id: 'labelEiJobTitle', key: 'popupIdentityJobTitle' },
    { id: 'niKindApiKey', key: 'popupNewKindApiKey', attr: 'title' },
    { id: 'niKindApiKey', key: 'popupNewKindApiKey' },
    { id: 'labelNiApiKey', key: 'popupApiKeyField' },
    { id: 'labelNiApiSecret', key: 'popupApiSecret' },
    { id: 'labelNiApiToken', key: 'popupApiToken' },
    { id: 'labelNiApiPermissions', key: 'popupApiPermissions' },
    { id: 'labelNiApiExpires', key: 'popupApiExpires' },
    { id: 'labelEiApiKey', key: 'popupApiKeyField' },
    { id: 'labelEiApiSecret', key: 'popupApiSecret' },
    { id: 'labelEiApiToken', key: 'popupApiToken' },
    { id: 'labelEiApiPermissions', key: 'popupApiPermissions' },
    { id: 'labelEiApiExpires', key: 'popupApiExpires' },
    { id: 'labelEiSshPublicKey', key: 'popupSshPublicKey' },
    { id: 'labelEiSshKeyType', key: 'popupSshKeyType' },
    { id: 'niGenerate', key: 'popupNewItemGenerateTitle', attr: 'title' },
    { id: 'niGenerate', key: 'popupGenerate' },
    { id: 'niSubmit', key: 'popupNewItemSave' },
    { id: 'niCancel', key: 'popupNewItemCancel' },
    { id: 'titleEditItem', key: 'popupEditTitle' },
    { id: 'labelEiName', key: 'popupEditName' },
    { id: 'labelEiUsername', key: 'popupEditUsername' },
    { id: 'labelEiPassword', key: 'popupEditNewPassword' },
    { id: 'eiPassword', key: 'popupEditNewPasswordHint', attr: 'placeholder' },
    { id: 'labelEiUrl', key: 'popupEditUrl' },
    { id: 'labelEiNote', key: 'popupNoteLabel' },
    { id: 'labelEiCardNumber', key: 'popupCardNumber' },
    { id: 'labelEiCardholder', key: 'popupCardholder' },
    { id: 'labelEiExpiry', key: 'popupCardExpiry' },
    { id: 'labelEiCvv', key: 'popupCardCvv' },
    { id: 'labelEiBank', key: 'popupCardBank' },
    { id: 'labelEiCardType', key: 'popupCardType' },
    { id: 'eiCvv', key: 'popupEditCvvHint', attr: 'placeholder' },
    { id: 'eiSubmit', key: 'popupEditSave' },
    { id: 'eiCancel', key: 'popupEditCancel' },
];

/**
 * Apply locale strings to the popup markup. `t` resolves a key to its
 * message (empty string = unknown key: the static default stays). Returns
 * which entries found no element or no message so tests and the caller can
 * spot contract drift.
 */
export function applyPopupI18n(
    doc: Document,
    entries: PopupI18nEntry[],
    t: (key: string) => string
): { missingElement: string[]; missingMessage: string[] } {
    const missingElement: string[] = [];
    const missingMessage: string[] = [];
    for (const entry of entries) {
        const el = doc.getElementById(entry.id);
        if (!el) {
            missingElement.push(`${entry.id}:${entry.key}`);
            continue;
        }
        const message = t(entry.key);
        if (!message) {
            missingMessage.push(`${entry.id}:${entry.key}`);
            continue;
        }
        if (entry.attr) {
            el.setAttribute(entry.attr, message);
        } else {
            el.textContent = message;
        }
    }
    return { missingElement, missingMessage };
}
