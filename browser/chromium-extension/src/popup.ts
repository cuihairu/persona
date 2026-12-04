import type { BridgeStatus } from './nativeBridge.js';
import type { DomainAssessment } from './domainPolicy.js';
import { hello, requestPairingCode, finalizePairing, getPairingState, generatePassword, saveCredential, updateItem, createItem, type UpdateItemRequest, getItemDetail, setFavorite, accountLogin, accountStatus, accountLogout, syncPushNow, syncResolveConflict, getTotp, getAutolock, setAutolock, lockNow, listItems, type ListItem } from './nativeBridge.js';
import { localFaceErrorText, localFaceStatus, localRowFacts, localRowSubtitle, localRowToCloudItem, localSearchDue, localSearchStart, localSearchStale, newLocalSearchState } from './popupLocalList.js';
import { renderDetail, type DetailTarget, type DetailAttachment, type CopyOutcome, type TotpPayload, type CopyRole } from './popupDetail.js';
import { openAndFill, waitForTabComplete, type TabUpdateApi } from './popupOpenFill.js';
import { renderWatchtower, type WatchtowerIssue, type WatchtowerReport } from './popupWatchtower.js';
import { activatableRows, steppedIndex, isNavKey, type NavRow } from './popupNav.js';
import { KIND_FILTERS, KIND_LABELS, collectTags, countByFacts, normalizeKind, rowVisible, isWeakMatch, type KindFilter, type RowFacts } from './popupFilter.js';
import { estimatePasswordStrength } from './genStrength.js';
import { buildGenRequest, type GenMode } from './genMode.js';
import { extractOrigin, buildNewItemRequest } from './newItemForm.js';
import { shapeEdit, type EditPrefill } from './editForm.js';
import { buildNoteCreateRequest, buildNoteEditRequest, noteData, type NoteEditPrefill } from './noteForm.js';
import { buildCardCreateRequest, buildCardEditRequest, type CardEditPrefill, type CardFields } from './cardForm.js';
import { buildIdentityCreateRequest, buildIdentityEditRequest, type IdentityEditPrefill, type IdentityFields } from './identityForm.js';
import { buildApiKeyCreateRequest, buildApiKeyEditRequest, apiKeyPrefill, type ApiKeyEditPrefill, type ApiKeyFields } from './apiKeyForm.js';
import { buildSshKeyEditRequest, sshKeyPrefill, type SshKeyEditPrefill, type SshKeyFields } from './sshKeyForm.js';
import { getAutofillSettings, setAutofillSettings, type AutofillSettings } from './settings.js';
import { AUTOLOCK_PRESETS, presetForSecs } from './popupAutolock.js';
import { commandRows, type RegisteredCommand } from './popupCommands.js';
import { appendBatches } from './popupLazyList.js';
import { getAutofillDefaultsForOrigin, setAutofillDefaultsForOrigin, type OriginAutofillDefaults } from './autofillDefaults.js';
import { contextHintLine, suggestionMetaLine } from './autofillUx.js';
import {
    connectViaBridge,
    loadCloudConn,
    saveCloudConn,
    saveCloudCache,
    loadCloudCache,
    isUsableCache,
    pullCloudOps,
    buildItemViews,
    decryptItemViews,
    conflictCopyViews,
    type CloudConn,
    type CloudListItem,
    type CloudItemView,
} from './cloudSync.js';
import { POPUP_I18N, applyPopupI18n } from './popupI18n.js';
import { clearGenHistory, loadGenHistory, pushGenHistory, saveGenHistory } from './genHistoryStore.js';

// Localize the markup before anything else: Chrome never substitutes
// __MSG_x__ in HTML pages, so the en defaults baked into popup.html must be
// overwritten with the active-locale strings at init.
applyPopupI18n(document, POPUP_I18N, (key) => chrome.i18n.getMessage(key));

const statusEl = document.getElementById('status');
const toggleButton = document.getElementById('toggle');
const endpointInput = document.getElementById('endpoint') as HTMLInputElement | null;
const formsContainer = document.getElementById('forms');
const domainStatusEl = document.getElementById('domainStatus');
const domainReasonsEl = document.getElementById('domainReasons');
const trustButton = document.getElementById('trustDomain');
const blockButton = document.getElementById('blockDomain');
const clearPolicyButton = document.getElementById('clearDomainPolicy');

const pairingStatusEl = document.getElementById('pairingStatus');
const requestPairingButton = document.getElementById('requestPairing');
const pairingCodeInput = document.getElementById('pairingCode') as HTMLInputElement | null;
const pairingHintEl = document.getElementById('pairingHint');
const finalizePairingButton = document.getElementById('finalizePairing');

const autofillStatusEl = document.getElementById('autofillStatus');
const suggestionsEl = document.getElementById('suggestions');

const inlineMenuOnFocusEl = document.getElementById('inlineMenuOnFocus') as HTMLInputElement | null;
const inlineMenuNoteEl = document.getElementById('inlineMenuNote') as HTMLElement | null;
const autoFillLoginOnFocusEl = document.getElementById('autoFillLoginOnFocus') as HTMLInputElement | null;
const autoFillLoginOnLoadEl = document.getElementById('autoFillLoginOnLoad') as HTMLInputElement | null;
const autoFillTotpOnFocusEl = document.getElementById('autoFillTotpOnFocus') as HTMLInputElement | null;
const autoFillTotpAfterLoginEl = document.getElementById('autoFillTotpAfterLogin') as HTMLInputElement | null;
const requireTrustedDomainEl = document.getElementById('requireTrustedDomain') as HTMLInputElement | null;
const savePromptEnabledEl = document.getElementById('savePromptEnabled') as HTMLInputElement | null;
const minMatchStrengthLoginEl = document.getElementById('minMatchStrengthLogin') as HTMLInputElement | null;
const minMatchStrengthTotpEl = document.getElementById('minMatchStrengthTotp') as HTMLInputElement | null;

let currentAssessment: DomainAssessment | undefined;
let currentHost: string | undefined;

const detailPaneEl = document.getElementById('detailPane');
let navList: (NavRow & { el: HTMLElement })[] = [];
let navIndex = -1;

function describeStatus(status?: BridgeStatus | null) {
    if (!status) return 'Bridge unavailable';
    const ts = new Date(status.lastChecked).toLocaleTimeString();
    const base = status.connected ? 'Connected' : 'Disconnected';
    const connectInfo = status.payload?.connect_available
        ? ` • Desktop linked (port ${status.payload.connect_port})`
        : ' • Desktop not linked';
    const detail = status.message ? ` – ${status.message}` : '';
    return `${base}${connectInfo}${detail} (${ts})`;
}

function updateStatus(status?: BridgeStatus | null) {
    if (statusEl) {
        statusEl.textContent = describeStatus(status);
    }
    if (endpointInput && status?.endpoint) {
        endpointInput.value = status.endpoint;
    }
}

async function refreshStoredStatus() {
    const status = await chrome.runtime.sendMessage({ type: 'persona_status_request' }).catch(() => null);
    updateStatus(status);
}

function normalizeNativeHost(endpoint: string | undefined): string | undefined | null {
    if (!endpoint) return undefined;
    const trimmed = endpoint.trim();
    if (!trimmed) return undefined;
    if (trimmed.startsWith('native:')) return trimmed.slice('native:'.length);
    if (trimmed === 'native') return undefined;
    return null;
}

async function refreshPairing() {
    if (!pairingStatusEl) return;

    const host = normalizeNativeHost(endpointInput?.value);
    if (host === null) {
        pairingStatusEl.textContent = 'Pairing only works with native: endpoints';
        return;
    }
    const [state, helloResp] = await Promise.all([getPairingState(), hello(host)]);

    if (!helloResp?.ok) {
        pairingStatusEl.textContent = `Pairing unavailable – ${helloResp?.error ?? 'bridge not reachable'}`;
        return;
    }

    const pairingRequired = Boolean(helloResp.payload?.pairing_required);
    const paired = Boolean(state?.pairingKeyB64);

    if (paired) {
        pairingStatusEl.textContent = 'Paired (authenticated)';
    } else if (pairingRequired) {
        pairingStatusEl.textContent = 'Pairing required';
    } else {
        pairingStatusEl.textContent = 'Not paired';
    }
}

function renderForms(snapshot: any) {
    if (!formsContainer) return;
    if (!snapshot?.forms?.length) {
        formsContainer.textContent = 'No forms detected on the active tab yet.';
        return;
    }
    const lines = snapshot.forms
        .map((form: any) => {
            const fields = form.fields?.map((field: any) => field.type).join(', ');
            return `• [${form.method}] score ${form.score} – ${fields}`;
        })
        .join('\n');
    formsContainer.textContent = `Host: ${snapshot.host}\n${lines}`;
}

function renderDomainAssessment(assessment?: DomainAssessment) {
    const hostDisplay = currentHost ?? 'N/A';
    if (domainStatusEl) {
        if (!assessment) {
            domainStatusEl.textContent = `No domain data yet (host: ${hostDisplay})`;
        } else {
            domainStatusEl.textContent = `Host ${hostDisplay} → ${assessment.risk.toUpperCase()}`;
        }
    }
    if (domainReasonsEl) {
        if (!assessment?.reasons?.length) {
            domainReasonsEl.textContent = 'No heuristics triggered.';
        } else {
            domainReasonsEl.textContent = assessment.reasons.map((reason) => `• ${reason}`).join('\n');
        }
    }
    updatePolicyButtons();
}

function updatePolicyButtons() {
    const hasHost = Boolean(currentHost);
    const policy = currentAssessment?.policy;
    if (trustButton) {
        trustButton.toggleAttribute('disabled', !hasHost || currentAssessment?.risk === 'trusted');
    }
    if (blockButton) {
        blockButton.toggleAttribute('disabled', !hasHost || currentAssessment?.risk === 'blocked');
    }
    if (clearPolicyButton) {
        clearPolicyButton.toggleAttribute('disabled', !policy);
    }
}

async function refreshForms() {
    const snapshot = await chrome.runtime.sendMessage({ type: 'persona_forms_request' }).catch(() => null);
    currentHost = snapshot?.host;
    currentAssessment = snapshot?.assessment;
    renderForms(snapshot);
    renderDomainAssessment(snapshot?.assessment);
}

async function applyPolicy(trust: 'trusted' | 'blocked') {
    if (!currentHost) return;
    await chrome.runtime
        .sendMessage({
            type: 'persona_domain_trust',
            host: currentHost,
            trust
        })
        .catch(() => null);
    await refreshForms();
}

async function clearPolicy() {
    if (!currentHost) return;
    if (!currentAssessment?.policy) return;
    await chrome.runtime
        .sendMessage({
            type: 'persona_domain_remove',
            host: currentHost
        })
        .catch(() => null);
    await refreshForms();
}

if (toggleButton) {
    toggleButton.addEventListener('click', async () => {
        updateStatus({
            connected: false,
            endpoint: endpointInput?.value ?? '',
            lastChecked: Date.now(),
            message: 'Probing bridge...'
        } as BridgeStatus);
        const result = await chrome.runtime
            .sendMessage({
                type: 'persona_ping',
                endpoint: endpointInput?.value || undefined
            })
            .catch(() => null);
        updateStatus(result);
        await refreshPairing().catch(() => null);
    });
}

if (requestPairingButton) {
    requestPairingButton.addEventListener('click', async () => {
        const host = normalizeNativeHost(endpointInput?.value);
        if (host === null) {
            if (pairingHintEl) pairingHintEl.textContent = 'Set endpoint to native:com.persona.native first.';
            await refreshPairing().catch(() => null);
            return;
        }
        const resp = await requestPairingCode(host).catch((e) => ({ ok: false, error: String(e) }) as any);
        if (!resp?.ok) {
            if (pairingHintEl) pairingHintEl.textContent = `Pairing request failed: ${resp?.error ?? 'unknown error'}`;
            await refreshPairing().catch(() => null);
            return;
        }
        const code = (resp as any).payload?.code;
        const approval = (resp as any).payload?.approval_command;
        if (pairingCodeInput && code) pairingCodeInput.value = code;
        if (pairingHintEl) pairingHintEl.textContent = approval ?? 'Run `persona bridge --approve-code <CODE>` then click Finalize.';
        await refreshPairing().catch(() => null);
    });
}

if (finalizePairingButton) {
    finalizePairingButton.addEventListener('click', async () => {
        const code = pairingCodeInput?.value?.trim();
        if (!code) return;
        const host = normalizeNativeHost(endpointInput?.value);
        if (host === null) {
            if (pairingHintEl) pairingHintEl.textContent = 'Set endpoint to native:com.persona.native first.';
            await refreshPairing().catch(() => null);
            return;
        }
        const resp = await finalizePairing(code, host).catch((e) => ({ ok: false, error: String(e) }) as any);
        if (!resp?.ok) {
            if (pairingHintEl) pairingHintEl.textContent = `Finalize failed: ${resp?.error ?? 'unknown error'}`;
        } else {
            if (pairingHintEl) pairingHintEl.textContent = 'Paired successfully.';
        }
        await refreshPairing().catch(() => null);
    });
}

if (trustButton) {
    trustButton.addEventListener('click', () => applyPolicy('trusted'));
}

if (blockButton) {
    blockButton.addEventListener('click', () => applyPolicy('blocked'));
}

if (clearPolicyButton) {
    clearPolicyButton.addEventListener('click', () => clearPolicy());
}

// ============ Password generator (bridge protocol v5) ============

const genLengthEl = document.getElementById('genLength') as HTMLInputElement | null;
const genLowerEl = document.getElementById('genLower') as HTMLInputElement | null;
const genUpperEl = document.getElementById('genUpper') as HTMLInputElement | null;
const genDigitsEl = document.getElementById('genDigits') as HTMLInputElement | null;
const genSymbolsEl = document.getElementById('genSymbols') as HTMLInputElement | null;
const genPronounceableEl = document.getElementById('genPronounceable') as HTMLInputElement | null;
const genWordsEl = document.getElementById('genWords') as HTMLInputElement | null;
const genModeCharsButton = document.getElementById('genModeChars') as HTMLButtonElement | null;
const genModeWordsButton = document.getElementById('genModeWords') as HTMLButtonElement | null;
const genCharsOptionsEl = document.getElementById('genCharsOptions');
const genWordsOptionsEl = document.getElementById('genWordsOptions');

// Generator mode segmented control (Characters / Passphrase)
let genMode: GenMode = 'characters';
function applyGenMode(mode: GenMode): void {
    genMode = mode;
    const passphrase = mode === 'passphrase';
    genCharsOptionsEl?.toggleAttribute('hidden', passphrase);
    genWordsOptionsEl?.toggleAttribute('hidden', !passphrase);
    genModeCharsButton?.setAttribute('aria-pressed', String(!passphrase));
    genModeWordsButton?.setAttribute('aria-pressed', String(passphrase));
}
if (genModeCharsButton) {
    genModeCharsButton.addEventListener('click', () => applyGenMode('characters'));
}
if (genModeWordsButton) {
    genModeWordsButton.addEventListener('click', () => applyGenMode('passphrase'));
}
applyGenMode('characters'); // sync aria-pressed with the markup default
const genGenerateButton = document.getElementById('genGenerate');
const genResultEl = document.getElementById('genResult');
const genCopyButton = document.getElementById('genCopy') as HTMLButtonElement | null;
const genFillButton = document.getElementById('genFill') as HTMLButtonElement | null;
const genStrengthEl = document.getElementById('genStrength');
const genHistoryEl = document.getElementById('genHistory');
const genHistoryClearButton = document.getElementById('genHistoryClear') as HTMLButtonElement | null;

// Recap of recently generated passwords, persisted to chrome.storage.local
// (cap 20). Generated passwords are not vault items — this is a convenience
// recap on the non-secret face, not a vault store.
let genHistory: string[] = [];
void loadGenHistory().then((history) => {
    genHistory = history;
    renderGenHistory();
});

/** Put a generated password in the result slot and expose the copy/fill actions. */
function showGenerated(password: string): void {
    if (!genResultEl) return;
    genResultEl.textContent = password;
    genCopyButton?.removeAttribute('hidden');
    genFillButton?.removeAttribute('hidden');
}

function hideGenerated(): void {
    genCopyButton?.setAttribute('hidden', '');
    genFillButton?.setAttribute('hidden', '');
}

function renderGenHistory(): void {
    if (!genHistoryEl) return;
    genHistoryEl.textContent = '';
    genHistoryEl.hidden = genHistory.length === 0;
    genHistoryClearButton?.toggleAttribute('hidden', genHistory.length === 0);
    for (const password of genHistory) {
        const row = document.createElement('div');
        row.className = 'item gh-row';
        const text = document.createElement('span');
        text.className = 'gh-pw';
        text.textContent = password;
        row.appendChild(text);
        row.title = chrome.i18n.getMessage('popupGenHistoryRestore') || 'Restore this generated password';
        row.addEventListener('click', () => {
            showGenerated(password);
            renderGenStrength(password);
        });
        genHistoryEl.appendChild(row);
    }
}

function renderGenStrength(password: string | null): void {
    if (!genStrengthEl) return;
    if (!password) {
        genStrengthEl.hidden = true;
        return;
    }
    const { score, band } = estimatePasswordStrength(password);
    genStrengthEl.hidden = false;
    genStrengthEl.className = `gen-strength band-${band}`;
    const fill = genStrengthEl.querySelector<HTMLElement>('.gs-fill');
    if (fill) fill.style.width = `${Math.max(4, score)}%`;
    const label = genStrengthEl.querySelector<HTMLElement>('.gs-label');
    if (label) label.textContent = `${band} · ${score}`;
}

if (genGenerateButton) {
    genGenerateButton.addEventListener('click', async () => {
        if (!genResultEl) return;
        genGenerateButton.toggleAttribute('disabled', true);
        genResultEl.textContent = 'Generating…';
        hideGenerated();
        renderGenStrength(null);
        const response = await generatePassword(buildGenRequest(genMode, {
            length: Number.parseInt(genLengthEl?.value ?? '16', 10),
            words: Number.parseInt(genWordsEl?.value ?? '5', 10),
            includeLowercase: genLowerEl?.checked ?? true,
            includeUppercase: genUpperEl?.checked ?? true,
            includeDigits: genDigitsEl?.checked ?? true,
            includeSymbols: genSymbolsEl?.checked ?? true,
            pronounceable: genPronounceableEl?.checked ?? false
        })).catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
        if (response?.ok && response.payload?.password) {
            showGenerated(response.payload.password);
            renderGenStrength(response.payload.password);
            genHistory = pushGenHistory(genHistory, response.payload.password);
            renderGenHistory();
            void saveGenHistory(genHistory);
        } else {
            genResultEl.textContent = `Error: ${response?.error ?? 'generation failed'}`;
            hideGenerated();
            renderGenStrength(null);
        }
        genGenerateButton.toggleAttribute('disabled', false);
    });
}

// Clear the persisted generator history: wipes the recap list and its
// storage entry. The visible list only renders non-empty, so the button is
// hidden alongside it between sessions.
if (genHistoryClearButton) {
    genHistoryClearButton.addEventListener('click', async () => {
        genHistory = [];
        renderGenHistory();
        await clearGenHistory();
    });
}

// genFill is only honest when the page can actually take the fill (1P
// disables "fill in page" without a password target): probe the active tab
// once at open. The page cannot gain focus while the popup is up, so the
// answer holds for this popup session; probe failure (no content script,
// chrome:// pages) means not fillable.
let genFillAvailable = false;
void chrome.runtime
    .sendMessage({ type: 'persona_gen_fill_probe' })
    .then((response: { ok?: boolean; fillable?: boolean } | null) => {
        genFillAvailable = Boolean(response?.ok && response?.fillable);
        genFillButton?.toggleAttribute('disabled', !genFillAvailable);
        if (!genFillAvailable) {
            genFillButton?.setAttribute(
                'title',
                chrome.i18n.getMessage('popupGenFillNoTargetTitle') || 'No password field on this page'
            );
        }
    })
    .catch(() => null);

// Copy the generated password via the page clipboard, then close the popup
// (1P copy-and-close semantics). This deliberately does NOT go through the
// native bridge copy command: that path is vault-item scoped and
// auto-clears; a generated password is not a vault item, so the copied
// value stays on the clipboard (the button title says so).
let genCopyResetTimer: ReturnType<typeof setTimeout> | null = null;
if (genCopyButton) {
    genCopyButton.addEventListener('click', async () => {
        const password = genResultEl?.textContent ?? '';
        if (!password || password === '—' || password.startsWith('Error:')) return;
        try {
            await navigator.clipboard.writeText(password);
        } catch {
            return;
        }
        genCopyButton.textContent = chrome.i18n.getMessage('popupGenCopied') || 'Copied';
        setTimeout(() => window.close(), 600);
        if (genCopyResetTimer !== null) clearTimeout(genCopyResetTimer);
        genCopyResetTimer = setTimeout(() => {
            if (genCopyButton) {
                genCopyButton.textContent = chrome.i18n.getMessage('popupGenCopy') || 'Copy';
            }
        }, 1500);
    });
}

// Fill the generated password into the current page's last-focused password
// field via the background → content-script relay. Feedback rides the same
// label-flip pattern as the copy action ("Filled" / "No field").
let genFillResetTimer: ReturnType<typeof setTimeout> | null = null;
if (genFillButton) {
    genFillButton.addEventListener('click', async () => {
        const password = genResultEl?.textContent ?? '';
        if (!password || password === '—' || password.startsWith('Error:')) return;
        if (!genFillAvailable) return;
        const response = await chrome.runtime
            .sendMessage({ type: 'persona_fill_generated', value: password })
            .catch(() => null);
        const filled = Boolean(response?.ok && response?.filled);
        genFillButton.textContent =
            chrome.i18n.getMessage(filled ? 'popupGenFilled' : 'popupGenNoField') ||
            (filled ? 'Filled' : 'No field');
        // a real fill hands control back to the page (1P semantics); a
        // "no field" answer keeps the popup up so the user can react
        if (filled) setTimeout(() => window.close(), 600);
        if (genFillResetTimer !== null) clearTimeout(genFillResetTimer);
        genFillResetTimer = setTimeout(() => {
            if (genFillButton) {
                genFillButton.textContent = chrome.i18n.getMessage('popupGenFill') || 'Fill in page';
            }
        }, 1500);
    });
}

// ============ Cloud vault (bridge protocol v6, M5 batch 1) ============

const cloudStatusEl = document.getElementById('cloudStatus');
const cloudConnectButton = document.getElementById('cloudConnect') as HTMLButtonElement | null;
const cloudRefreshButton = document.getElementById('cloudRefresh') as HTMLButtonElement | null;
const cloudPushButton = document.getElementById('cloudPush') as HTMLButtonElement | null;
const cloudItemsEl = document.getElementById('cloudItems');
const kindBarEl = document.getElementById('kindBar');
const tagBarEl = document.getElementById('tagBar');
const filterEmptyEl = document.getElementById('filterEmpty');

// ============ Vault kind filter (chips + combined search) ============
// Filter state is module-level so the chip bar and the search box both feed
// one combined pass (category AND tag AND text); rows carry their kind on
// data-kind and their tags on data-tags (JSON).

let kindFilter: KindFilter = 'all';
// 1P Tags nav: null = every row; a tag name = only rows carrying it.
let activeTag: string | null = null;
// Live batched render pass — cancelled when a newer render starts so two
// concurrent passes cannot interleave their batches into one list.
let activeListRun: { cancel(): void } | null = null;

// Local face search rounds (EXT-1P-058): the search box asks the bridge for a
// filtered list instead of filtering the truncated 500-row reply client-side.
let localSearch = newLocalSearchState();
// True while the vault list is served by the local (bridge) face — set by
// loadLocalVault, cleared by pullAndRender (the cloud face filters itself).
let localFaceActive = false;
let localSearchTimer: ReturnType<typeof setTimeout> | null = null;
const LOCAL_SEARCH_DEBOUNCE_MS = 120;

const KIND_GLYPHS: Record<string, string> = {
    password: 'L',
    totp: 'T',
    bank_card: 'C',
    secure_note: 'N',
    identity: 'I',
    ssh_key: 'S',
    api_key: 'A',
    other: '•'
};

function refreshKindBar(rows: RowFacts[]): void {
    if (!kindBarEl) return;
    const counts = countByFacts(rows);
    kindBarEl.textContent = '';
    for (const filter of KIND_FILTERS) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'chip';
        chip.textContent = `${KIND_LABELS[filter]} (${counts[filter]})`;
        chip.setAttribute('aria-pressed', String(kindFilter === filter));
        chip.addEventListener('click', () => {
            kindFilter = filter;
            for (const other of kindBarEl.querySelectorAll('button')) {
                other.setAttribute('aria-pressed', String(other === chip));
            }
            applyVaultFilters();
        });
        kindBarEl.appendChild(chip);
    }
}

/** 1P Tags nav face (EXT-1P-027): one chip per distinct tag with the hit
 * count, toggling the tag dimension of the combined filter. Hidden
 * entirely when no item carries tags — a tag-less vault must not show an
 * empty nav section. */
function refreshTagBar(rows: RowFacts[]): void {
    if (!tagBarEl) return;
    const tags = collectTags(rows);
    tagBarEl.hidden = tags.length === 0;
    if (activeTag !== null && !tags.includes(activeTag)) activeTag = null;
    tagBarEl.textContent = '';
    for (const tag of tags) {
        const count = rows.filter((r) => (r.tags ?? []).includes(tag)).length;
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'chip';
        chip.textContent = `#${tag} (${count})`;
        chip.setAttribute('aria-pressed', String(activeTag === tag));
        chip.addEventListener('click', () => {
            activeTag = activeTag === tag ? null : tag;
            for (const other of tagBarEl.querySelectorAll('button')) {
                other.setAttribute('aria-pressed', String(other === chip && activeTag !== null));
            }
            applyVaultFilters();
        });
        tagBarEl.appendChild(chip);
    }
}

/** Combined category+text visibility for the vault list. Hides conflict
 * sub-rows together with their parent item; toggles the filter empty-state
 * hint when rows exist but the current filters match none. Returns the
 * number of rows left visible. */
function applyVaultFilters(): number {
    if (!cloudItemsEl) return 0;
    const query = searchInput?.value ?? '';
    let visible = 0;
    let rows = 0;
    let parentVisible = true;
    for (const child of Array.from(cloudItemsEl.children)) {
        const el = child as HTMLElement;
        if (el.classList.contains('item')) {
            rows += 1;
            let rowTags: string[] = [];
            try {
                rowTags = JSON.parse(el.dataset.tags ?? '[]') as string[];
            } catch {
                // a corrupted payload filters as tag-less, never throws
            }
            const facts: RowFacts = { kind: el.dataset.kind, favorite: el.dataset.favorite === 'true', tags: rowTags, hasAttachments: el.dataset.hasAttachments === 'true' };
            parentVisible = rowVisible(facts, el.textContent ?? '', kindFilter, query, activeTag);
            el.style.display = parentVisible ? '' : 'none';
            if (parentVisible) visible += 1;
        } else {
            // conflict copies ride along with their parent row
            el.style.display = parentVisible ? '' : 'none';
        }
    }
    const filtered = visible === 0 && rows > 0 && (kindFilter !== 'all' || query.trim() !== '' || activeTag !== null);
    if (filterEmptyEl) filterEmptyEl.hidden = !filtered;
    return visible;
}

function vaultSection(): HTMLElement | null {
    return cloudItemsEl ? cloudItemsEl.closest('.card') : null;
}

function cloudErrorText(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
}

function setCloudStatus(text: string) {
    if (cloudStatusEl) cloudStatusEl.textContent = text;
}

function setCloudConnected(conn: CloudConn | undefined) {
    cloudRefreshButton?.toggleAttribute('disabled', !conn);
    cloudPushButton?.toggleAttribute('disabled', !conn);
    setCloudStatus(
        conn ? `Connected • device ${conn.deviceName} • ${conn.serverUrl}` : 'Not connected'
    );
}

/** Render the cloud item list. items[i] and views[i] correspond one to one (decryptItemViews is order-preserving).
 * Items with concurrent conflict copies expand in place to show each version, with a "Keep this version" resolve button per copy. */
async function renderCloudItems(items: CloudListItem[], views: CloudItemView[], conn: CloudConn) {
    if (!cloudItemsEl) return;
    cloudItemsEl.textContent = '';
    const live = items.filter((item) => !item.deleted);
    // Documents bucket (EXT-1P-048): which items carry attachments on this
    // device. Best-effort like the per-item detail fetch — no bridge answer
    // filters every row as attachment-less.
    const attachedIds = new Set<string>();
    try {
        const listed = await chrome.runtime.sendMessage({ type: 'persona_list_attachment_items' });
        if (listed?.ok && Array.isArray(listed.payload?.item_ids)) {
            for (const id of listed.payload.item_ids as string[]) attachedIds.add(id);
        }
    } catch {
        // bridge absent: every row filters as attachment-less
    }
    const liveFacts = live.map((item) => ({
        kind: item.meta?.credential_type ?? item.kind,
        favorite: item.meta?.is_favorite === true,
        tags: item.meta?.tags ?? [],
        hasAttachments: attachedIds.has(item.item_id)
    }));
    refreshKindBar(liveFacts);
    refreshTagBar(liveFacts);

    if (!live.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = items.length ? 'All items deleted upstream.' : 'Vault is empty.';
        cloudItemsEl.appendChild(empty);
        applyVaultFilters();
        return;
    }

    // Build + append in fixed-size batches (popupLazyList): one paint per
    // batch instead of a single giant synchronous DOM pass over the whole
    // vault; a 500-item list first-paints after the first batch. A newer
    // pass cancels this one, so two passes never interleave batches.
    activeListRun?.cancel();
    const run = appendBatches(
        cloudItemsEl,
        async (i) => {
            const item = items[i];
            if (item.deleted) return null;
            const frag = document.createDocumentFragment();

        const row = document.createElement('div');
        row.className = 'item';
        row.dataset.action = 'detail';
        row.dataset.kind = item.meta?.credential_type ?? item.kind;
        row.dataset.favorite = String(item.meta?.is_favorite === true);
        row.dataset.tags = JSON.stringify(item.meta?.tags ?? []);
        row.dataset.hasAttachments = String(attachedIds.has(item.item_id));

        const glyph = document.createElement('div');
        glyph.className = 'glyph';
        glyph.textContent = KIND_GLYPHS[normalizeKind(item.meta?.credential_type ?? item.kind)] ?? 'L';

        const meta = document.createElement('div');
        meta.className = 'meta';
        const t = document.createElement('div');
        t.className = 't';
        t.textContent = item.meta?.name ?? item.item_id;
        const s = document.createElement('div');
        s.className = 's';
        if (item.decrypt_error) {
            s.textContent = `decrypt failed (${item.decrypt_error})`;
        } else if (item.meta) {
            const bits = [item.meta.credential_type, item.meta.security_level];
            if (item.meta.username) bits.push(item.meta.username);
            if (item.conflict_count > 0) bits.push(`${item.conflict_count} in conflict`);
            s.textContent = bits.join(' • ');
        } else {
            s.textContent = item.kind;
        }
        meta.appendChild(t);
        meta.appendChild(s);

        const tail = document.createElement('div');
        tail.className = 'tail';
        if (item.meta) {
            // Favorite star (set_favorite, protocol v9) — a real write now,
            // glyph moves only after the native answer. The kind bar counts
            // favorites, so refresh it after every flip.
            const star = document.createElement('button');
            star.type = 'button';
            star.className = 'fav-star';
            const paintStar = (fav: boolean) => {
                star.textContent = fav ? '★' : '☆';
                star.title = fav ? 'Remove from favorites' : 'Add to favorites';
                star.setAttribute('aria-pressed', String(fav));
            };
            paintStar(item.meta.is_favorite === true);
            star.addEventListener('click', async (ev) => {
                ev.stopPropagation();
                if (!item.meta) return;
                star.disabled = true;
                const resp = await setFavorite(item.item_id, item.meta.is_favorite !== true).catch(() => null);
                star.disabled = false;
                if (!resp?.ok || !resp.payload) {
                    setCloudStatus('favorite update failed');
                    return;
                }
                item.meta.is_favorite = resp.payload.favorite;
                paintStar(resp.payload.favorite);
                const facts = items.filter((live) => !live.deleted).map((live) => ({
                    kind: live.meta?.credential_type ?? live.kind,
                    favorite: live.meta?.is_favorite === true,
                    tags: live.meta?.tags ?? [],
                    hasAttachments: attachedIds.has(live.item_id)
                }));
                refreshKindBar(facts);
                refreshTagBar(facts);
            });
            tail.appendChild(star);
        }
        const host = hostFromMeta(item.meta?.url);
        if (host) tail.appendChild(document.createTextNode(host));

        row.addEventListener('click', () => {
            cloudItemsEl.querySelectorAll('.item.selected').forEach((el) => el.classList.remove('selected'));
            row.classList.add('selected');
            void openVaultDetail(item);
        });

        row.appendChild(glyph);
        row.appendChild(meta);
        row.appendChild(tail);
        frag.appendChild(row);

        if (item.conflict_count > 0) {
            const copies = await conflictCopyViews(views[i], conn.groupKeyHex);
            for (const copy of copies) {
                const copyRow = document.createElement('div');
                copyRow.className = 'conflict';

                const label = document.createElement('span');
                const bits = [`↳ ${copy.meta?.name ?? copy.op_id}`, `device ${copy.device_id.slice(0, 8)}`];
                if (copy.deleted) bits.push('tombstone');
                if (copy.decrypt_error) bits.push(`decrypt failed (${copy.decrypt_error})`);
                label.textContent = bits.join(' • ');

                const keepBtn = document.createElement('button');
                keepBtn.className = 'action secondary';
                keepBtn.textContent = 'Keep this version';
                keepBtn.addEventListener('click', async () => {
                    keepBtn.toggleAttribute('disabled', true);
                    setCloudStatus('Resolving conflict via local bridge…');
                    try {
                        const resp = await syncResolveConflict(item.item_id, copy.op_id);
                        if (!resp?.ok) {
                            setCloudStatus(`Resolve failed – ${resp?.error ?? 'unknown error'}`);
                            return;
                        }
                        setCloudStatus('Conflict resolved • refreshing…');
                        await pullAndRender(conn);
                    } finally {
                        keepBtn.toggleAttribute('disabled', false);
                    }
                });

                copyRow.appendChild(label);
                copyRow.appendChild(keepBtn);
                frag.appendChild(copyRow);
            }
        }
        return frag;
        },
        items.length
    );
    activeListRun = run;
    await run.done;
    if (activeListRun === run) applyVaultFilters();
}

// ============ Local vault list (bridge protocol v11, EXT-1P-055) ============
// The list face that works with no Connect server: metadata rows straight
// from the bridge (list_items), rendered into the same container with the
// same row DOM as the cloud face, so the kind/tag/search filters and the
// detail pane work unchanged (row→item mapping lives in popupLocalList.ts
// alongside the other pure local-face decisions). Cloud-only bits (conflict
// copies, decrypt errors) have no local analogue. The status line stays
// honest: this is local data, never posed as synced.

async function renderLocalItems(items: ListItem[]) {
    if (!cloudItemsEl) return;
    cloudItemsEl.textContent = '';
    const attachedIds = new Set<string>();
    try {
        const listed = await chrome.runtime.sendMessage({ type: 'persona_list_attachment_items' });
        if (listed?.ok && Array.isArray(listed.payload?.item_ids)) {
            for (const id of listed.payload.item_ids as string[]) attachedIds.add(id);
        }
    } catch {
        // bridge absent: every row filters as attachment-less
    }
    const refreshFacts = () =>
        localRowFacts(items, (item) => attachedIds.has(item.item_id));
    refreshKindBar(refreshFacts());
    refreshTagBar(refreshFacts());

    if (!items.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = 'Vault is empty.';
        cloudItemsEl.appendChild(empty);
        applyVaultFilters();
        return;
    }

    activeListRun?.cancel();
    const run = appendBatches(
        cloudItemsEl,
        async (i) => {
            const row = items[i];
            const frag = document.createDocumentFragment();
            const el = document.createElement('div');
            el.className = 'item';
            el.dataset.action = 'detail';
            el.dataset.kind = row.credential_type;
            el.dataset.favorite = String(row.is_favorite);
            el.dataset.tags = '[]';
            el.dataset.hasAttachments = String(attachedIds.has(row.item_id));

            const glyph = document.createElement('div');
            glyph.className = 'glyph';
            glyph.textContent = KIND_GLYPHS[normalizeKind(row.credential_type)] ?? 'L';

            const meta = document.createElement('div');
            meta.className = 'meta';
            const t = document.createElement('div');
            t.className = 't';
            t.textContent = row.name;
            const s = document.createElement('div');
            s.className = 's';
            s.textContent = localRowSubtitle(row);
            meta.appendChild(t);
            meta.appendChild(s);

            const tail = document.createElement('div');
            tail.className = 'tail';
            const star = document.createElement('button');
            star.type = 'button';
            star.className = 'fav-star';
            const paintStar = (fav: boolean) => {
                star.textContent = fav ? '★' : '☆';
                star.title = fav ? 'Remove from favorites' : 'Add to favorites';
                star.setAttribute('aria-pressed', String(fav));
            };
            paintStar(row.is_favorite);
            star.addEventListener('click', async (ev) => {
                ev.stopPropagation();
                star.disabled = true;
                const resp = await setFavorite(row.item_id, !row.is_favorite).catch(() => null);
                star.disabled = false;
                if (!resp?.ok || !resp.payload) {
                    setCloudStatus('favorite update failed');
                    return;
                }
                row.is_favorite = resp.payload.favorite;
                paintStar(resp.payload.favorite);
                el.dataset.favorite = String(row.is_favorite);
                refreshKindBar(refreshFacts());
                refreshTagBar(refreshFacts());
            });
            tail.appendChild(star);
            const host = hostFromMeta(row.url);
            if (host) tail.appendChild(document.createTextNode(host));

            el.addEventListener('click', () => {
                cloudItemsEl.querySelectorAll('.item.selected').forEach((sel) => sel.classList.remove('selected'));
                el.classList.add('selected');
                void openVaultDetail(localRowToCloudItem(row));
            });

            el.appendChild(glyph);
            el.appendChild(meta);
            el.appendChild(tail);
            frag.appendChild(el);
            return frag;
        },
        items.length
    );
    activeListRun = run;
    await run.done;
    if (activeListRun === run) applyVaultFilters();
}

/** Local face loader: the no-Connect-server branch of initCloudVault. The
 * search box queries the bridge (EXT-1P-058), so rows beyond the reply cap
 * stay reachable by name/username; a reply that outlived its search round is
 * dropped instead of rendering over the newer list. Errors surface in the
 * status line with lock/pair CTA wording — never a silent empty list. */
async function loadLocalVault(query = localSearch.query) {
    if (!cloudItemsEl) return;
    const generation = localSearchStart(localSearch, query);
    const resp = await listItems(query || undefined).catch(() => null);
    if (localSearchStale(localSearch, generation)) return;
    localFaceActive = true;
    if (!resp?.ok || !resp.payload) {
        cloudItemsEl.textContent = '';
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = localFaceErrorText(resp?.error);
        cloudItemsEl.appendChild(empty);
        setCloudStatus('Local vault unavailable');
        return;
    }
    await renderLocalItems(resp.payload.items);
    setCloudStatus(localFaceStatus(resp.payload.total, resp.payload.truncated));
}

// ---- item detail (right pane) ----

function originFromMeta(url?: string | null): string | undefined {
    if (!url) return undefined;
    try {
        return new URL(url).origin;
    } catch {
        return undefined;
    }
}

function hostFromMeta(url?: string | null): string {
    if (!url) return '';
    try {
        return new URL(url).host;
    } catch {
        return '';
    }
}

function buildVaultTarget(item: CloudListItem): DetailTarget {
    return {
        itemId: item.item_id,
        title: item.meta?.name ?? item.item_id,
        subtitle: item.meta?.username ?? undefined,
        credentialType: item.meta?.credential_type ?? item.kind,
        url: originFromMeta(item.meta?.url),
        source: 'vault'
    };
}

async function openVaultDetail(item: CloudListItem) {
    const target = buildVaultTarget(item);
    const active = await getActiveTabOrigin().catch(() => null);
    const kind = (target.credentialType ?? '').toLowerCase();

    // get_item_detail (protocol v9): metadata timestamps for every kind,
    // display fields for cards. A failed fetch degrades gracefully — cards
    // fall back to the copy-only face, the footer just stays hidden.
    const detail = await getItemDetail(item.item_id).catch(() => null);
    if (detail?.ok && detail.payload) {
        const p = detail.payload;
        target.isFavorite = p.is_favorite;
        target.timestamps = {
            createdAt: p.created_at,
            updatedAt: p.updated_at,
            lastUsedAt: p.last_used_at
        };
        if (p.fields?.length) {
            target.fields = p.fields.map((f) => ({
                id: f.id,
                label: f.label,
                value: f.value,
                fieldType: f.field_type,
                section: f.section
            }));
        }
        if (p.card) {
            const c = p.card;
            target.card = {
                cardNumber: c.card_number,
                cardholderName: c.cardholder_name,
                expiryDate: c.expiry_date,
                bankName: c.bank_name,
                cardType: c.card_type
            };
        }
        if (p.identity) {
            target.identity = p.identity;
        }
        if (p.secure_note) {
            target.secureNote = p.secure_note;
        }
        if (p.api_key) {
            target.apiKey = p.api_key;
        }
        if (p.ssh_key) {
            target.sshKey = p.ssh_key;
        }
    }

    // Attachments (EXT-1P-048): metadata listing is best-effort — a
    // failed or absent listing leaves the pane without the section.
    const listing = await chrome.runtime
        .sendMessage({ type: 'persona_list_attachments', itemId: item.item_id })
        .catch(() => null);
    if (listing?.ok && Array.isArray(listing.payload?.attachments)) {
        target.attachments = listing.payload.attachments;
    }

    // Attachment actions ride every face (files can hang off any kind)
    const attachmentActions: {
        downloadAttachment: (file: DetailAttachment) => void;
        removeAttachment: (file: DetailAttachment) => void;
    } = {
        downloadAttachment: (file) => void downloadAttachmentToDisk(file),
        removeAttachment: (file) => void removeAttachmentById(file.id, item)
    };

    const bucket = normalizeKind(kind);
    if (bucket === 'bank_card') {
        const fill = active ? () => void fillFromDetail(item.item_id, 'card') : undefined;
        // Edit (EXT-1P-052): the six-field card record; prefill from the
        // detail face's card block (cvv absent there by doctrine — the
        // pane's cvv starts blank = keep the stored one).
        const card = target.card;
        const edit = card
            ? () =>
                  openEditPane(item, target, {
                      card: {
                          cardNumber: card.cardNumber ?? '',
                          cardholderName: card.cardholderName ?? '',
                          expiryDate: card.expiryDate ?? '',
                          cvv: '',
                          bankName: card.bankName ?? '',
                          cardType: card.cardType ?? ''
                      }
                  })
            : undefined;
        showDetail(target, {
            fill,
            fillLabel: fill ? 'Fill card on page' : undefined,
            edit,
            ...attachmentActions
        });
        return;
    }
    // identity: display face only — form filling stays out (EXT-1P-047);
    // Edit opens the record face when the payload is loaded (full prefill,
    // every field visible — no concealed values)
    if (bucket === 'identity') {
        const id = target.identity;
        const edit = id
            ? () =>
                  openEditPane(item, target, {
                      identity: {
                          firstName: id.first_name ?? '',
                          lastName: id.last_name ?? '',
                          username: id.username ?? '',
                          email: id.email ?? '',
                          phone: id.phone ?? '',
                          birthday: id.birthday ?? '',
                          address: id.address ?? '',
                          idNumber: id.id_number ?? '',
                          passportNumber: id.passport_number ?? '',
                          driverLicense: id.driver_license ?? '',
                          taxId: id.tax_id ?? '',
                          organization: id.organization ?? '',
                          jobTitle: id.job_title ?? ''
                      }
                  })
            : undefined;
        showDetail(target, { edit, ...attachmentActions });
        return;
    }
    // secure note: nothing to fill on a page; Edit opens the note-mode
    // face when the payload is loaded (no payload → no baseline to diff)
    if (bucket === 'secure_note') {
        const noteBody = target.secureNote?.note;
        const edit =
            noteBody !== undefined ? () => openEditPane(item, target, { noteBody }) : undefined;
        showDetail(target, { edit, ...attachmentActions });
        return;
    }
    // api key: secrets are copy-only — there is no page shape to fill;
    // Edit opens the record face (the detail block carries the full
    // payload, so the prefill is complete)
    if (bucket === 'api_key') {
        const key = target.apiKey;
        const edit = key
            ? () => openEditPane(item, target, { apiKey: apiKeyPrefill(key) })
            : undefined;
        showDetail(target, { edit, ...attachmentActions });
        return;
    }
    // ssh key: no web form to fill — the public key is a copy face only,
    // the private half never leaves the native process (EXT-1P-049);
    // Edit opens the public-material face (edit-only: there is no create
    // face — key material enters through native surfaces, not a paste box)
    if (bucket === 'ssh_key') {
        const sk = target.sshKey;
        const edit = sk
            ? () => openEditPane(item, target, { sshKey: sshKeyPrefill(sk) })
            : undefined;
        showDetail(target, { edit, ...attachmentActions });
        return;
    }

    const fill = active
        ? () => void fillFromDetail(item.item_id, bucket === 'totp' ? 'totp' : 'password')
        : undefined;
    // Edit (EXT-1P-051): wired for the login-ish kinds the edit pane
    // covers; other kinds show no Edit button until their forms land.
    const edit =
        bucket === 'password' || bucket === 'totp' ? () => openEditPane(item, target) : undefined;
    showDetail(target, {
        fill,
        fillLabel: fill ? 'Fill on page' : undefined,
        edit,
        ...attachmentActions
    });
}

/** Download one attachment: relay to the native bridge (gesture-gated,
 * size-capped there), then hand the decoded bytes to the browser's
 * download flow via a blob anchor (no extra permission). */
async function downloadAttachmentToDisk(file: { id: string; filename: string; mime_type?: string }) {
    const response = (await chrome.runtime.sendMessage({
        type: 'persona_download_attachment',
        attachmentId: file.id
    }).catch(() => null)) as { ok?: boolean; error?: string; payload?: { data_b64?: string } } | null;
    const status = document.querySelector('[data-role="status"]') as HTMLElement | null;
    if (!response?.ok || !response.payload?.data_b64) {
        if (status) {
            status.textContent = response?.error ?? 'attachment download failed';
            status.classList.add('err');
        }
        return;
    }
    const bytes = Uint8Array.from(atob(response.payload.data_b64), (c) => c.charCodeAt(0));
    const blob = new Blob([bytes], { type: file.mime_type || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = file.filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    if (status) {
        status.textContent = `Downloaded ${file.filename}`;
        status.classList.remove('err');
    }
}

/** Delete one attachment (two-click confirmed in the pane), then re-open
 * the detail so the section reflects the native answer. */
async function removeAttachmentById(attachmentId: string, item: CloudListItem): Promise<boolean> {
    const response = (await chrome.runtime.sendMessage({
        type: 'persona_delete_attachment',
        attachmentId
    }).catch(() => null)) as { ok?: boolean; error?: string } | null;
    if (!response?.ok) {
        const status = document.querySelector('[data-role="status"]') as HTMLElement | null;
        if (status) {
            status.textContent = response?.error ?? 'attachment delete failed';
            status.classList.add('err');
        }
        return false;
    }
    await openVaultDetail(item);
    // The list/chip facts (Documents count, row badges) are pull-time
    // values — refresh them so the deleted attachment stops counting.
    void initCloudVault();
    return true;
}

async function fillFromDetail(itemId: string, kind: 'password' | 'totp' | 'card') {
    const active = await getActiveTabOrigin();
    if (!active) return;
    const type =
        kind === 'card'
            ? 'persona_popup_fill_card'
            : kind === 'totp'
                ? 'persona_popup_fill_totp'
                : 'persona_popup_fill_password';
    await chrome.tabs.sendMessage(active.tabId, { type, itemId }).catch(() => null);
}

async function copyFromDetail(
    origin: string | undefined,
    itemId: string,
    field: CopyRole
): Promise<CopyOutcome> {
    if (!origin) return { ok: false, error: 'no known origin for this item' };
    const resp = await chrome.runtime
        .sendMessage({ type: 'persona_copy', origin, itemId, field, userGesture: true })
        .catch(() => null);
    if (!resp?.success) return { ok: false, error: resp?.error ?? 'copy failed' };
    if (!resp?.data?.copied) return { ok: false, error: 'native side refused the copy' };
    return { ok: true, clearAfterSeconds: resp?.data?.clear_after_seconds };
}

async function loadTotpFor(origin: string | undefined, itemId: string): Promise<TotpPayload | { error: string }> {
    if (!origin) return { error: 'no known origin for this item' };
    const resp = await getTotp(origin, itemId, true).catch(() => null);
    if (!resp?.ok) return { error: resp?.error ?? 'bridge unavailable' };
    const payload = resp.payload as { code?: string; remaining_seconds?: number; period?: number } | undefined;
    if (!payload?.code) return { error: 'no 2FA secret stored for this item' };
    return {
        code: payload.code,
        remainingSeconds: payload.remaining_seconds ?? 30,
        period: payload.period ?? 30
    };
}

// Open & Fill tab APIs (chrome surface bound once at module scope)
const TAB_LOAD_TIMEOUT_MS = 15000;
const tabUpdateApi: TabUpdateApi = {
    addUpdateListener: (cb) => chrome.tabs.onUpdated.addListener(cb),
    removeUpdateListener: (cb) => chrome.tabs.onUpdated.removeListener(cb)
};

function showDetail(
    target: DetailTarget,
    opts?: {
        fill?: () => void;
        fillLabel?: string;
        edit?: () => void;
        downloadAttachment?: (attachment: DetailAttachment) => void;
        removeAttachment?: (attachment: DetailAttachment) => void;
    }
) {
    if (!detailPaneEl) return;
    renderDetail(detailPaneEl, target, {
        copyField: (field) => copyFromDetail(target.url, target.itemId, field),
        loadTotp: () => loadTotpFor(target.url, target.itemId),
        fill: opts?.fill,
        fillLabel: opts?.fillLabel,
        edit: opts?.edit,
        downloadAttachment: opts?.downloadAttachment,
        removeAttachment: opts?.removeAttachment,
        openAndFill: target.url
            ? () => {
                  // Open & Fill rides the context-menu relay: new active
                  // tab → wait for load → persona_popup_fill_* to that
                  // tab's content script. The popup usually closes at
                  // active:true; page-side feedback is the content
                  // script's own notification.
                  void openAndFill(
                      { url: target.url, itemId: target.itemId, credentialType: target.credentialType },
                      {
                          createTab: (url) => chrome.tabs.create({ url, active: true }),
                          waitForTabComplete: (tabId) =>
                              waitForTabComplete(tabId, TAB_LOAD_TIMEOUT_MS, tabUpdateApi),
                          sendMessage: (tabId, message) => chrome.tabs.sendMessage(tabId, message)
                      }
                  ).catch((e) => console.error('[popup] open & fill failed:', e));
              }
            : undefined,
        toggleFavorite:
            target.isFavorite !== undefined
                ? async () => {
                      const resp = await setFavorite(target.itemId, target.isFavorite !== true).catch(() => null);
                      if (!resp?.ok || !resp.payload) return null;
                      target.isFavorite = resp.payload.favorite;
                      return resp.payload.favorite;
                  }
                : undefined
    });
    setConsoleMode(false);
    // picking an item leaves the form — the right-pane views are exclusive
    setNewItemOpen(false);
    hideEditPane();
}

async function pullAndRender(conn: CloudConn) {
    // The cloud face filters its own rows; stop routing the search box to the
    // bridge listing.
    localFaceActive = false;
    try {
        setCloudStatus(`Pulling from ${conn.serverUrl}…`);
        const pull = await pullCloudOps(conn);
        await saveCloudCache({
            server_url: conn.serverUrl,
            ops: pull.ops,
            next_cursor: pull.next_cursor,
            synced_at: Date.now()
        });
        const views = buildItemViews(pull.ops);
        const items = await decryptItemViews(views, conn.groupKeyHex);
        await renderCloudItems(items, views, conn);
        const live = items.filter((item) => !item.deleted).length;
        const conflicts = views.filter((view) => view.conflicts.length > 0).length;
        const parts = [`Connected • ${live} items`, `${pull.ops.length} ops`];
        if (conflicts > 0) parts.push(`${conflicts} in conflict (pending adjudication)`);
        setCloudStatus(parts.join(' • '));
    } catch (error) {
        // Offline fallback (M5 batch 4a): the local ciphertext cache (chrome.storage.local) is still there —
        // re-decrypt and render, label the cache time honestly in the status line, never pose as live data
        const cache = await loadCloudCache().catch(() => undefined);
        if (isUsableCache(cache, conn) && cache) {
            const views = buildItemViews(cache.ops);
            const items = await decryptItemViews(views, conn.groupKeyHex);
            await renderCloudItems(items, views, conn);
            const live = items.filter((item) => !item.deleted).length;
            const ageMin = Math.max(0, Math.round((Date.now() - cache.synced_at) / 60000));
            setCloudStatus(
                `Offline – showing ${live} cached items from ${ageMin} min ago – pull failed: ${cloudErrorText(error)}`
            );
        } else {
            setCloudStatus(`Pull failed – ${cloudErrorText(error)}`);
        }
    }
}

cloudConnectButton?.addEventListener('click', async () => {
    cloudConnectButton.toggleAttribute('disabled', true);
    setCloudStatus('Connecting via local bridge…');
    try {
        const conn = await connectViaBridge();
        // best-effort: request host permission for the sync server (while inside the user-click context);
        // a refusal does not block us — if the server sends CORS, fetch still works
        try {
            await chrome.permissions.request({ origins: [`${new URL(conn.serverUrl).origin}/*`] });
        } catch {
            // permissions API unavailable or denied: carry on, the pull phase reports errors honestly
        }
        await saveCloudConn(conn);
        setCloudConnected(conn);
        await pullAndRender(conn);
    } catch (error) {
        setCloudStatus(`Connect failed – ${cloudErrorText(error)}`);
    } finally {
        cloudConnectButton.toggleAttribute('disabled', false);
    }
});

cloudRefreshButton?.addEventListener('click', async () => {
    const conn = await loadCloudConn();
    if (!conn) {
        setCloudStatus('Not connected — connect via local bridge first.');
        setCloudConnected(undefined);
        return;
    }
    await pullAndRender(conn);
});

cloudPushButton?.addEventListener('click', async () => {
    cloudPushButton?.toggleAttribute('disabled', true);
    setCloudStatus('Running sync cycle via local bridge…');
    try {
        const resp = await syncPushNow();
        if (!resp?.ok || !resp.payload) {
            setCloudStatus(`Sync failed – ${resp?.error ?? 'unknown error'}`);
            return;
        }
        const r = resp.payload;
        const parts = [
            `pushed ${r.pushed}`,
            `pulled ${r.pulled} (materialized ${r.materialized})`
        ];
        if (r.backfilled > 0) parts.push(`backfilled ${r.backfilled}`);
        if (r.conflicts > 0) parts.push(`${r.conflicts} conflicts pending adjudication`);
        if (r.pending_identity > 0) parts.push(`${r.pending_identity} pending identity`);
        setCloudStatus(`Synced • ${parts.join(' • ')}`);
        // the push changed the remote oplog — pull once more to refresh the list
        const conn = await loadCloudConn();
        if (conn) await pullAndRender(conn);
    } finally {
        const conn = await loadCloudConn();
        cloudPushButton?.toggleAttribute('disabled', !conn);
    }
});

async function initCloudVault() {
    try {
        const conn = await loadCloudConn();
        setCloudConnected(conn);
        if (conn) await pullAndRender(conn);
        else await loadLocalVault();
    } catch {
        setCloudConnected(undefined);
        await loadLocalVault();
    }
}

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
    if (newItemPaneEl) newItemPaneEl.hidden = true;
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

// ============ Account (bridge protocol v7, M5 batch 2) ============

const accountStatusEl = document.getElementById('accountStatus');
const accountIdInput = document.getElementById('accountId') as HTMLInputElement | null;
const accountPasswordInput = document.getElementById('accountPassword') as HTMLInputElement | null;
const accountLoginButton = document.getElementById('accountLoginBtn') as HTMLButtonElement | null;
const accountLogoutButton = document.getElementById('accountLogoutBtn') as HTMLButtonElement | null;

function setAccountStatus(text: string) {
    if (accountStatusEl) accountStatusEl.textContent = text;
}

async function refreshAccountStatus() {
    const resp = await accountStatus().catch((e: unknown) => ({ ok: false, error: String(e) }) as any);
    if (!resp?.ok) {
        setAccountStatus(`Unavailable – ${resp?.error ?? 'bridge not reachable'}`);
        return;
    }
    const payload = resp.payload as { has_session: boolean; server_configured: boolean } | undefined;
    if (!payload) {
        setAccountStatus('Unavailable – malformed response');
        return;
    }
    if (payload.has_session) {
        setAccountStatus('Signed in');
    } else if (payload.server_configured) {
        setAccountStatus('Not signed in');
    } else {
        setAccountStatus('Not signed in (sync server not configured)');
    }
    if (accountLogoutButton) {
        accountLogoutButton.toggleAttribute('disabled', !payload.has_session);
    }
}

accountLoginButton?.addEventListener('click', async () => {
    const accountId = accountIdInput?.value?.trim();
    const password = accountPasswordInput?.value ?? '';
    if (!accountId || !password) {
        setAccountStatus('Account ID and password are required.');
        return;
    }
    accountLoginButton?.toggleAttribute('disabled', true);
    setAccountStatus('Signing in…');
    try {
        const resp = await accountLogin({
            account_id: accountId,
            password,
            device_name: 'browser-extension'
        });
        if (!resp?.ok) {
            setAccountStatus(`Sign-in failed – ${resp?.error ?? 'unknown error'}`);
            return;
        }
        const payload = resp.payload as { expires_in_secs: number; session_key_fingerprint: string };
        setAccountStatus(
            `Signed in • token valid ${Math.round(payload.expires_in_secs / 60)} min • fingerprint ${payload.session_key_fingerprint.slice(0, 12)}…`
        );
        if (accountPasswordInput) accountPasswordInput.value = '';
    } finally {
        accountLoginButton?.toggleAttribute('disabled', false);
        await refreshAccountStatus().catch(() => null);
    }
});

accountLogoutButton?.addEventListener('click', async () => {
    const accountId = accountIdInput?.value?.trim();
    if (!accountId) {
        setAccountStatus('Account ID is required to sign out.');
        return;
    }
    accountLogoutButton?.toggleAttribute('disabled', true);
    try {
        const resp = await accountLogout(accountId);
        if (!resp?.ok) {
            setAccountStatus(`Sign-out failed – ${resp?.error ?? 'unknown error'}`);
            return;
        }
        const payload = resp.payload as { revoked_on_server: boolean };
        setAccountStatus(
            payload.revoked_on_server ? 'Signed out (session revoked)' : 'Signed out (local token cleared)'
        );
    } finally {
        accountLogoutButton?.toggleAttribute('disabled', false);
        await refreshAccountStatus().catch(() => null);
    }
});

document.addEventListener('DOMContentLoaded', () => {
    refreshStoredStatus();
    refreshForms();
    refreshPairing().catch(() => null);
    refreshAutofill().catch(() => null);
    refreshSettings().catch(() => null);
    initCloudVault().catch(() => null);
    refreshAccountStatus().catch(() => null);
    refreshWatchtower().catch(() => null);
});

// ============ Watchtower card (bridge protocol v8) ============

const watchtowerCard = document.getElementById('watchtowerCard');
const watchtowerBody = document.getElementById('watchtowerBody');

/**
 * Fetch the health report through the background and fill the card. Any
 * failure (bridge asleep, locked vault, old protocol) leaves the card
 * hidden — an unavailable scan must not look like a clean vault.
 */
async function refreshWatchtower() {
    if (!watchtowerCard || !watchtowerBody) return;
    const response = (await chrome.runtime.sendMessage({ type: 'persona_health_scan' }).catch(() => null)) as
        | { success: boolean; data?: WatchtowerReport; error?: string }
        | null;
    if (!response?.success || !response.data) return;

    renderWatchtower(watchtowerBody, response.data, { onOpen: openWatchtowerIssue });
    attachBreachCheckAction(response.data);
    watchtowerCard.hidden = false;
}

/** Metadata-only detail pane for a Watchtower hit row. */
function openWatchtowerIssue(issue: WatchtowerIssue): void {
    // Metadata-only detail: the report carries no username/kind, so
    // the pane shows the issue facts; copy/fill inside degrade
    // honestly if the item is out of scope for the bridge call.
    const target: DetailTarget = {
        itemId: issue.item_id,
        title: issue.name,
        subtitle: issue.detail,
        source: 'vault'
    };
    showDetail(target);
}

/**
 * The opt-in breach check (1Password Watchtower parity): the offline scan
 * never touches the network, so the breached verdict is a separate,
 * explicit action. The button disappears once a check has run inside this
 * report (`breach_status` no longer "skipped").
 */
function attachBreachCheckAction(report: WatchtowerReport): void {
    if (!watchtowerCard) return;
    document.getElementById('wtCheckBreaches')?.remove();
    if (report.breach_status && report.breach_status !== 'skipped') return;
    const btn = document.createElement('button');
    btn.id = 'wtCheckBreaches';
    btn.className = 'action secondary';
    btn.type = 'button';
    btn.textContent = chrome.i18n.getMessage('popupWatchtowerCheckBreaches') || 'Check for breaches';
    btn.addEventListener('click', () => {
        btn.disabled = true;
        void runBreachCheck(btn);
    });
    watchtowerCard.appendChild(btn);
}

/** Send the opt-in check and re-render the card with the answered report. */
async function runBreachCheck(btn: HTMLButtonElement): Promise<void> {
    if (!watchtowerCard || !watchtowerBody) return;
    const response = (await chrome.runtime.sendMessage({ type: 'persona_check_breaches' }).catch(() => null)) as
        | { success: boolean; data?: WatchtowerReport; error?: string }
        | null;
    btn.remove();
    if (!response?.success || !response.data) {
        // The offline report stays on screen; a failed check must never
        // look like a completed clean one.
        return;
    }
    renderWatchtower(watchtowerBody, response.data, { onOpen: openWatchtowerIssue });
    attachBreachCheckAction(response.data);
}

async function getActiveTabOrigin(): Promise<{ tabId: number; origin: string } | null> {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs?.[0];
    if (!tab?.id || !tab.url) return null;
    try {
        const url = new URL(tab.url);
        return { tabId: tab.id, origin: url.origin };
    } catch {
        return null;
    }
}

function renderSuggestions(
    items: any[],
    tabId: number,
    origin: string,
    defaults: OriginAutofillDefaults | null,
    context?: any
) {
    if (!suggestionsEl) return;
    suggestionsEl.textContent = '';

    // Stage 4: the bridge's identity-level context suggestion (advisory —
    // the ordering already reflects it; this just explains it).
    const hint = contextHintLine(context);
    if (hint) {
        const banner = document.createElement('div');
        banner.className = 'context-hint';
        banner.textContent = hint;
        suggestionsEl.appendChild(banner);
    }

    if (!items?.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = 'No suggestions for this page.';
        suggestionsEl.appendChild(empty);
        return;
    }

    for (const item of items) {
        const kind = (item.credential_type ?? 'password') as string;
        if (kind === 'bank_card') {
            renderCardRow(item);
            continue;
        }
        const isDefault =
            kind === 'totp'
                ? defaults?.totpItemId === item.item_id
                : defaults?.passwordItemId === item.item_id;

        const row = document.createElement('div');
        row.className = 'item';
        row.dataset.action = 'fill';
        row.dataset.kind = kind;

        // 1P-style weak-hit fading: TLD+1/containment-only matches dim.
        if (isWeakMatch(item.match_strength)) {
            row.classList.add('weak');
            row.title = 'Weak site match';
        }

        const glyph = document.createElement('div');
        glyph.className = 'glyph';
        glyph.textContent = kind === 'totp' ? 'T' : 'L';

        const meta = document.createElement('div');
        meta.className = 'meta';
        const t = document.createElement('div');
        t.className = 't';
        t.textContent = `${item.title ?? item.item_id}${isDefault ? ' (Default)' : ''}`;
        const s = document.createElement('div');
        s.className = 's';
        s.textContent = suggestionMetaLine(item);
        meta.appendChild(t);
        meta.appendChild(s);

        const tail = document.createElement('div');
        tail.className = 'tail';

        const star = document.createElement('button');
        star.className = 'minibtn';
        star.textContent = isDefault ? '★' : '☆';
        star.title = isDefault ? 'Clear default for this site' : 'Set as default for this site';
        star.setAttribute('aria-pressed', String(isDefault));
        star.addEventListener('click', async (ev) => {
            ev.stopPropagation();
            const patch =
                kind === 'totp'
                    ? { totpItemId: isDefault ? undefined : item.item_id }
                    : { passwordItemId: isDefault ? undefined : item.item_id };
            await setAutofillDefaultsForOrigin(origin, patch as any).catch(() => null);
            await refreshAutofill().catch(() => null);
        });
        tail.appendChild(star);

        const copyBtn = document.createElement('button');
        copyBtn.className = 'minibtn';
        copyBtn.textContent = '⧉';
        copyBtn.title = kind === 'totp' ? 'Copy 2FA code' : 'Copy password';
        copyBtn.addEventListener('click', async (ev) => {
            ev.stopPropagation();
            const active = await getActiveTabOrigin();
            if (!active) return;
            await requestCopy(active.origin, item.item_id, kind === 'totp' ? 'totp' : 'password');
        });
        tail.appendChild(copyBtn);

        if (kind !== 'totp' && item.username_hint) {
            const copyUserBtn = document.createElement('button');
            copyUserBtn.className = 'minibtn';
            copyUserBtn.textContent = '@';
            copyUserBtn.title = 'Copy username';
            copyUserBtn.addEventListener('click', async (ev) => {
                ev.stopPropagation();
                const active = await getActiveTabOrigin();
                if (!active) return;
                await requestCopy(active.origin, item.item_id, 'username');
            });
            tail.appendChild(copyUserBtn);
        }

        row.addEventListener('click', async () => {
            const messageType = kind === 'totp' ? 'persona_popup_fill_totp' : 'persona_popup_fill_password';
            await chrome.tabs.sendMessage(tabId, { type: messageType, itemId: item.item_id }).catch(() => null);
        });

        row.appendChild(glyph);
        row.appendChild(meta);
        row.appendChild(tail);
        suggestionsEl.appendChild(row);
    }
}

/**
 * Bank-card suggestion row. Card filling is URL-independent (cards have no
 * canonical site), so actions are: fill the card on the page, or copy a
 * field — including CVV, which is copy-only by design (never filled).
 */
function renderCardRow(item: any) {
    if (!suggestionsEl) return;

    const row = document.createElement('div');
    row.className = 'item';
    row.dataset.action = 'fill';
    row.dataset.kind = 'bank_card';

    const glyph = document.createElement('div');
    glyph.className = 'glyph';
    glyph.textContent = 'C';

    const meta = document.createElement('div');
    meta.className = 'meta';
    const t = document.createElement('div');
    t.className = 't';
    t.textContent = item.title ?? item.item_id;
    const s = document.createElement('div');
    s.className = 's';
    s.textContent = suggestionMetaLine(item);
    meta.appendChild(t);
    meta.appendChild(s);

    const tail = document.createElement('div');
    tail.className = 'tail';
    // CVV is copy-only by design (never filled), so it stays a copy action.
    for (const [glyphText, field, label] of [
        ['#', 'card_number', 'Copy card number'],
        ['E', 'expiry_date', 'Copy expiry date'],
        ['✱', 'cvv', 'Copy CVV (copy-only, never filled)']
    ] as Array<[string, CopyField, string]>) {
        const copyBtn = document.createElement('button');
        copyBtn.className = 'minibtn';
        copyBtn.textContent = glyphText;
        copyBtn.title = label;
        copyBtn.addEventListener('click', async (ev) => {
            ev.stopPropagation();
            const active = await getActiveTabOrigin();
            if (!active) return;
            await requestCopy(active.origin, item.item_id, field);
        });
        tail.appendChild(copyBtn);
    }

    row.addEventListener('click', async () => {
        const active = await getActiveTabOrigin();
        if (!active) return;
        await chrome.tabs
            .sendMessage(active.tabId, { type: 'persona_popup_fill_card', itemId: item.item_id })
            .catch(() => null);
        window.close();
    });

    row.appendChild(glyph);
    row.appendChild(meta);
    row.appendChild(tail);
    suggestionsEl.appendChild(row);
}

async function refreshAutofill() {
    if (!autofillStatusEl) return;
    const active = await getActiveTabOrigin();
    if (!active) {
        autofillStatusEl.textContent = 'Open a normal web page to see suggestions.';
        return;
    }

    autofillStatusEl.textContent = `Origin: ${active.origin}`;

    const resp = await chrome.runtime
        .sendMessage({ type: 'persona_get_suggestions', origin: active.origin })
        .catch(() => null);

    if (!resp?.success) {
        autofillStatusEl.textContent = `Suggestions unavailable – ${resp?.error ?? 'bridge not connected'}`;
        renderSuggestions([], active.tabId, active.origin, null);
        return;
    }

    // Card suggestions ride a second request (form_type=card): every active
    // bank card, independent of the page URL. Failures just drop the section.
    const cardResp = await chrome.runtime
        .sendMessage({ type: 'persona_get_suggestions', origin: active.origin, formType: 'card' })
        .catch(() => null);
    const cardItems = cardResp?.success ? cardResp?.data?.items ?? [] : [];

    const items = resp?.data?.items ?? resp?.data?.payload?.items ?? resp?.data?.items;
    const context = resp?.data?.context ?? resp?.data?.payload?.context ?? null;
    const defaults = await getAutofillDefaultsForOrigin(active.origin).catch(() => null);
    renderSuggestions([...(items ?? []), ...cardItems], active.tabId, active.origin, defaults, context);
}

type CopyField = 'password' | 'username' | 'totp' | 'card_number' | 'cardholder_name' | 'expiry_date' | 'cvv';

async function requestCopy(origin: string, itemId: string, field: CopyField) {
    if (!autofillStatusEl) return;
    autofillStatusEl.textContent = `Copying ${field}...`;
    const resp = await chrome.runtime
        .sendMessage({
            type: 'persona_copy',
            origin,
            itemId,
            field,
            userGesture: true
        })
        .catch(() => null);

    if (!resp?.success) {
        autofillStatusEl.textContent = `Copy failed – ${resp?.error ?? 'unknown error'}`;
        return;
    }

    const copied = Boolean(resp?.data?.copied);
    autofillStatusEl.textContent = copied ? `Copied ${field}` : `Copy failed`;
}

function clampMatchStrength(value: number): number {
    if (!Number.isFinite(value)) return 90;
    return Math.max(0, Math.min(100, Math.round(value)));
}

/**
 * Mutual exclusion (1Password semantics): while the inline menu owns field
 * focus, the silent focus-fill switch is disabled (value preserved) and a
 * note explains the takeover. Menu off → the old switch comes back.
 */
function applySilentFillMutualExclusion(settings: AutofillSettings) {
    if (inlineMenuOnFocusEl) inlineMenuOnFocusEl.checked = settings.inlineMenuOnFocus;
    const menuOn = settings.inlineMenuOnFocus;
    if (autoFillLoginOnFocusEl) autoFillLoginOnFocusEl.disabled = menuOn;
    if (inlineMenuNoteEl) inlineMenuNoteEl.hidden = !menuOn;
}

async function refreshSettings() {
    const settings = await getAutofillSettings();
    applySilentFillMutualExclusion(settings);
    if (autoFillLoginOnFocusEl) autoFillLoginOnFocusEl.checked = settings.autoFillLoginOnFocus;
    if (autoFillLoginOnLoadEl) autoFillLoginOnLoadEl.checked = settings.autoFillLoginOnLoad;
    if (autoFillTotpOnFocusEl) autoFillTotpOnFocusEl.checked = settings.autoFillTotpOnFocus;
    if (autoFillTotpAfterLoginEl) autoFillTotpAfterLoginEl.checked = settings.autoFillTotpAfterLogin;
    if (requireTrustedDomainEl) requireTrustedDomainEl.checked = settings.requireTrustedDomain;
    if (savePromptEnabledEl) savePromptEnabledEl.checked = settings.savePromptEnabled;
    if (minMatchStrengthLoginEl) minMatchStrengthLoginEl.value = String(settings.minMatchStrengthLogin);
    if (minMatchStrengthTotpEl) minMatchStrengthTotpEl.value = String(settings.minMatchStrengthTotp);
}

function bindSettings() {
    inlineMenuOnFocusEl?.addEventListener('change', async () => {
        applySilentFillMutualExclusion(await setAutofillSettings({ inlineMenuOnFocus: Boolean(inlineMenuOnFocusEl.checked) }));
    });
    autoFillLoginOnFocusEl?.addEventListener('change', () => {
        void setAutofillSettings({ autoFillLoginOnFocus: Boolean(autoFillLoginOnFocusEl.checked) });
    });
    autoFillLoginOnLoadEl?.addEventListener('change', () => {
        void setAutofillSettings({ autoFillLoginOnLoad: Boolean(autoFillLoginOnLoadEl.checked) });
    });
    autoFillTotpOnFocusEl?.addEventListener('change', () => {
        void setAutofillSettings({ autoFillTotpOnFocus: Boolean(autoFillTotpOnFocusEl.checked) });
    });
    autoFillTotpAfterLoginEl?.addEventListener('change', () => {
        void setAutofillSettings({
            autoFillTotpAfterLogin: Boolean(autoFillTotpAfterLoginEl.checked)
        });
    });
    requireTrustedDomainEl?.addEventListener('change', () => {
        void setAutofillSettings({ requireTrustedDomain: Boolean(requireTrustedDomainEl.checked) });
    });
    savePromptEnabledEl?.addEventListener('change', () => {
        void setAutofillSettings({ savePromptEnabled: Boolean(savePromptEnabledEl.checked) });
    });
    minMatchStrengthLoginEl?.addEventListener('change', () => {
        const raw = Number(minMatchStrengthLoginEl.value);
        void setAutofillSettings({ minMatchStrengthLogin: clampMatchStrength(raw) });
    });
    minMatchStrengthTotpEl?.addEventListener('change', () => {
        const raw = Number(minMatchStrengthTotpEl.value);
        void setAutofillSettings({ minMatchStrengthTotp: clampMatchStrength(raw) });
    });
}

bindSettings();

// Incognito access status: the API is callback-based and the answer is
// runtime state, so it stays out of the static i18n table — the markup
// carries the en default and this resolves with the active locale.
const incognitoStatusEl = document.getElementById('incognitoStatus');
if (incognitoStatusEl) {
    void new Promise<boolean>((resolve) => chrome.extension.isAllowedIncognitoAccess(resolve)).then((allowed) => {
        incognitoStatusEl.textContent = chrome.i18n.getMessage(
            allowed ? 'popupIncognitoAllowed' : 'popupIncognitoNotAllowed'
        );
    });
}

// Auto-lock timeout (daemon config via the native bridge): populate the
// preset select with localized labels, reflect the configured value,
// persist on change. Unavailable bridge → select disabled + status note;
// a non-preset daemon value (custom config edit) keeps the select
// untouched and shows the raw seconds instead of snapping to a tier.
const autolockSelectEl = document.getElementById('autolockSelect') as HTMLSelectElement | null;
const autolockStatusEl = document.getElementById('autolockStatus');
if (autolockSelectEl) {
    // Localized option labels; the shipped markup's en strings are the
    // fallback (same policy as the static i18n table).
    const fallbackLabels = new Map<string, string>(
        Array.from(autolockSelectEl.options).map((o) => [o.value, o.textContent ?? ''])
    );
    autolockSelectEl.replaceChildren(
        ...AUTOLOCK_PRESETS.map((preset) => {
            const opt = document.createElement('option');
            opt.value = String(preset.secs);
            opt.textContent =
                chrome.i18n.getMessage(preset.labelKey) || fallbackLabels.get(String(preset.secs)) || '';
            return opt;
        })
    );
    void getAutolock().then((response) => {
        const secs = response.ok ? response.payload?.inactivity_timeout_secs : undefined;
        if (typeof secs !== 'number') {
            autolockSelectEl.toggleAttribute('disabled', true);
            if (autolockStatusEl) {
                autolockStatusEl.textContent =
                    chrome.i18n.getMessage('popupAutolockUnavailable') || 'Bridge unavailable';
            }
            return;
        }
        if (presetForSecs(secs)) {
            autolockSelectEl.value = String(secs);
        } else if (autolockStatusEl) {
            autolockStatusEl.textContent = `${secs}s`;
        }
    });
    autolockSelectEl.addEventListener('change', async () => {
        const secs = Number(autolockSelectEl.value);
        autolockSelectEl.toggleAttribute('disabled', true);
        try {
            const response = await setAutolock(secs);
            if (autolockStatusEl) {
                autolockStatusEl.textContent = response.ok
                    ? chrome.i18n.getMessage('popupAutolockSaved') || 'Saved'
                    : response.error || 'Save failed';
            }
        } catch {
            if (autolockStatusEl) autolockStatusEl.textContent = 'Save failed';
        } finally {
            autolockSelectEl.toggleAttribute('disabled', false);
        }
    });
}

// Lock now (1Password topbar lock parity): locks the daemon's vault; the
// follow-up status + vault refreshes re-derive the locked state through
// the normal paths (status chip from the background poll, vault pane via
// the usual pull — which now reports the locked failure honestly).
const lockButtonEl = document.getElementById('lockBtn') as HTMLButtonElement | null;
lockButtonEl?.addEventListener('click', async () => {
    lockButtonEl.toggleAttribute('disabled', true);
    try {
        const response = await lockNow();
        if (response.ok) {
            if (statusEl) {
                statusEl.textContent =
                    chrome.i18n.getMessage('popupLockedNow') || 'Vault locked';
            }
            // Force a fresh status through the native bridge (the cached
            // one predates the lock), then re-pull the vault pane through
            // its normal path — which reports the locked failure honestly.
            await chrome.runtime.sendMessage({ type: 'persona_ping' }).catch(() => null);
            await refreshStoredStatus();
            await initCloudVault();
        } else if (statusEl) {
            statusEl.textContent = response.error || 'Lock failed';
        }
    } catch {
        if (statusEl) statusEl.textContent = 'Lock failed';
    } finally {
        lockButtonEl.toggleAttribute('disabled', false);
    }
});

// Keyboard shortcuts panel: live chrome.commands.getAll (user-rebound
// keys render truthfully; the stale static hint used to list bindings
// the manifest does not even register). Unset bindings stay visible as
// the prompt to fix them under chrome://extensions/shortcuts.
const shortcutsEl = document.getElementById('shortcuts');
if (shortcutsEl) {
    void new Promise<RegisteredCommand[]>((resolve) => {
        chrome.commands.getAll((cmds) =>
            resolve(
                (cmds ?? []).map((c) => ({
                    name: c.name ?? '',
                    description: c.description,
                    shortcut: c.shortcut
                }))
            )
        );
    })
        .then((commands) => {
            const wrap = document.createElement('div');
            wrap.className = 'tiny';
            wrap.style.lineHeight = '1.9';
            for (const row of commandRows(commands ?? [])) {
                const line = document.createElement('div');
                const kbd = document.createElement('kbd');
                kbd.textContent = row.shortcut || chrome.i18n.getMessage('popupShortcutNotSet') || '—';
                const label = (row.labelKey && chrome.i18n.getMessage(row.labelKey)) || row.label;
                line.appendChild(kbd);
                line.appendChild(document.createTextNode(` ${label}`));
                wrap.appendChild(line);
            }
            shortcutsEl.replaceChildren(wrap);
        })
        .catch(() => null);
}

// ============ Popup shell: theme, console pane, search filter ============
// Pure presentation-layer wiring on top of the operator logic above; every
// element it touches outside its own ids is optional and null-guarded.

const rootEl = document.documentElement;

function applyTheme(theme: 'light' | 'dark' | null): void {
    if (theme) rootEl.setAttribute('data-theme', theme);
    else rootEl.removeAttribute('data-theme');
}

const themeBtn = document.getElementById('themeBtn');

async function initTheme(): Promise<void> {
    try {
        const stored = await chrome.storage.local.get('popupTheme');
        const theme = stored.popupTheme as 'light' | 'dark' | undefined;
        if (theme === 'light' || theme === 'dark') applyTheme(theme);
        // no stored preference: leave the authored attribute (and the system
        // media query) in charge
    } catch {
        // storage unavailable: keep whatever the document already declares
    }
    themeBtn?.addEventListener('click', async () => {
        const current = rootEl.getAttribute('data-theme')
            ?? (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
        const next = current === 'dark' ? 'light' : 'dark';
        applyTheme(next);
        try {
            await chrome.storage.local.set({ popupTheme: next });
        } catch {
            // storage unavailable (e.g. devtools preview): theme still applies for the session
        }
    });
}

void initTheme();

function setConsoleMode(on: boolean) {
    document.body.classList.toggle('mode-console', on);
    consoleBtn?.setAttribute('aria-pressed', on ? 'true' : 'false');
}

const consoleBtn = document.getElementById('consoleBtn');
consoleBtn?.addEventListener('click', () => {
    setConsoleMode(!document.body.classList.contains('mode-console'));
});

function collectNavRows() {
    const els = Array.from(document.querySelectorAll<HTMLElement>('.pane-left .item'));
    navList = els
        .filter((el) => el.getClientRects().length > 0)
        .map((el, i) => ({ key: String(i), visible: true, isFill: el.dataset.action === 'fill', el }));
}

function applyNavSelection() {
    for (const el of document.querySelectorAll<HTMLElement>('.pane-left .item.selected')) {
        el.classList.remove('selected');
    }
    const current = activatableRows(navList)[navIndex];
    if (current) {
        current.el.classList.add('selected');
        current.el.scrollIntoView({ block: 'nearest' });
    }
}

function clearNavSelection() {
    navIndex = -1;
    applyNavSelection();
}

const searchInput = document.getElementById('searchInput') as HTMLInputElement | null;
if (searchInput) {
    window.addEventListener('keydown', (e) => {
        const active = document.activeElement;
        const searchFocused = active === searchInput;
        const inText = active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement;

        if (e.key === '/' && !inText) {
            e.preventDefault();
            searchInput.focus();
            return;
        }
        // arrows/enter/esc stay out of the way while typing in form inputs
        if (inText && !searchFocused) return;
        if (!isNavKey(e.key)) return;

        if (e.key === 'Escape') {
            if (document.body.classList.contains('mode-console')) {
                setConsoleMode(false);
                return;
            }
            if (navIndex >= 0) {
                clearNavSelection();
                return;
            }
            if (searchInput.value) {
                searchInput.value = '';
                searchInput.dispatchEvent(new Event('input'));
                return;
            }
            if (document.activeElement === searchInput) {
                searchInput.blur();
                return;
            }
            // cascade exhausted: the popup itself is the remaining layer
            window.close();
            return;
        }

        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            collectNavRows();
            const visible = activatableRows(navList);
            navIndex = steppedIndex(visible.length, navIndex, e.key === 'ArrowDown' ? 1 : -1);
            applyNavSelection();
            return;
        }

        // Enter activates the selected row; with nothing selected it takes
        // the first visible row (the top suggestion when searching).
        e.preventDefault();
        collectNavRows();
        const visible = activatableRows(navList);
        if (!visible.length) return;
        if (navIndex < 0 || navIndex >= visible.length) {
            navIndex = steppedIndex(visible.length, navIndex, 1);
        }
        const target = visible[navIndex];
        if (target) {
            target.el.classList.add('selected');
            target.el.click();
        }
    });

    const sections = Array.from(document.querySelectorAll<HTMLElement>('.pane-left .card'));
    const vaultCard = vaultSection();
    const otherSections = sections.filter((section) => section !== vaultCard);
    searchInput.addEventListener('input', () => {
        const q = searchInput.value.trim().toLowerCase();
        for (const section of otherSections) {
            const items = Array.from(section.querySelectorAll<HTMLElement>('.item'));
            const controls = Array.from(section.querySelectorAll<HTMLElement>('button, input, .gen-result'));
            const textMatch = (el: HTMLElement) => (el.textContent ?? '').toLowerCase().includes(q);
            let visible = true;
            if (q) {
                const itemsVisible = items.filter(textMatch);
                const controlsVisible = controls.filter(textMatch);
                visible = itemsVisible.length > 0 || controlsVisible.length > 0
                    || textMatch(section);
                items.forEach((it) => { it.style.display = itemsVisible.includes(it) ? '' : 'none'; });
            } else {
                items.forEach((it) => { it.style.display = ''; });
            }
            section.style.display = visible ? '' : 'none';
        }
        // vault card rides the combined kind+text filter; it stays visible
        // without a query even when a kind chip matches nothing (the
        // filter empty-state hint takes over)
        const vaultVisible = applyVaultFilters();
        if (vaultCard) {
            vaultCard.style.display = vaultVisible > 0 || !q ? '' : 'none';
        }
        // The local face re-asks the bridge for the query (EXT-1P-058):
        // filtering the truncated 500-row reply client-side made rows past
        // the cap unreachable. A blank query restores the full local list,
        // and a reply from a superseded round is dropped by the loader.
        if (localFaceActive && localSearchDue(localSearch, q)) {
            if (localSearchTimer) clearTimeout(localSearchTimer);
            localSearchTimer = setTimeout(() => {
                localSearchTimer = null;
                if (localSearchDue(localSearch, q)) void loadLocalVault(q);
            }, LOCAL_SEARCH_DEBOUNCE_MS);
        }
    });

    refreshKindBar([]);
    applyVaultFilters();

    // open-into-search: the popup's primary action is finding a credential
    // (mirrors the reference managers' open-to-search behavior)
    searchInput.focus({ preventScroll: true });
}
