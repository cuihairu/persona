import { generatePassword } from "../nativeBridge.js";
import { estimatePasswordStrength } from "../genStrength.js";
import { buildGenRequest, type GenMode } from "../genMode.js";
import { clearGenHistory, loadGenHistory, pushGenHistory, saveGenHistory } from "../genHistoryStore.js";

export function setupGenerator() {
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

    applyGenMode('characters');

    // sync aria-pressed with the markup default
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
}
