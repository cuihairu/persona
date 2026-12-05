import { getAutolock, setAutolock, lockNow } from "../nativeBridge.js";
import { getAutofillSettings, setAutofillSettings, type AutofillSettings } from "../settings.js";
import { AUTOLOCK_PRESETS, presetForSecs } from "../popupAutolock.js";
import { commandRows, type RegisteredCommand } from "../popupCommands.js";

export function setupSettings(
    { statusEl, refreshStoredStatus, initCloudVault }: {
        statusEl: HTMLElement | null;
        refreshStoredStatus: () => Promise<void>;
        initCloudVault: () => Promise<void>;
    }
) {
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

    return { refreshSettings };
}
