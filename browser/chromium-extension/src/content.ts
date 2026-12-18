import { observeForms, type DetectedForm, type DetectedField } from './formScanner.js';
import { evaluateDomain, type DomainAssessment, type DomainPolicy } from './domainPolicy.js';
import {
    DEFAULT_AUTOFILL_SETTINGS,
    getAutofillSettings,
    onAutofillSettingsChanged,
    type AutofillSettings
} from './settings.js';
import {
    getAutofillDefaultsForOrigin,
    onAutofillDefaultsChanged,
    setAutofillDefaultsForOrigin,
    type OriginAutofillDefaults
} from './autofillDefaults.js';
import {
    freshTotpWaitMs,
    pickSuggestion,
    shouldWaitForFreshTotp,
    totpCopiedNotice,
    totpFilledNotice
} from './autofillUx.js';
import { extractSaveProposal, type SaveProposal, type SaveScanInput } from './saveDetect.js';
import { planLoginStep } from './loginSteps.js';
import { mountPersonaUi } from './shadowUi.js';
import { isTrustedPasskeyOrigin } from './passkeyOrigin.js';

import { state } from './content/state.js';
import { refreshOriginDefaults, fetchSuggestions, getDomainAssessmentCached } from './content/suggestions.js';
import { maybeAutoFillLogin, handleKeydown, handleInputFocus } from './content/fill.js';
import { fillGeneratedPassword, pickGeneratedFillTarget, trackPasswordFocus } from './content/genFill.js';
import { pickBestForShortcut } from './autofillUx.js';
import { handleFillCommand } from './content/fillRequests.js';
import { requestFill, requestTotp } from './content/fillRequests.js';
import { showNotification, showSearchOverlay, showSuggestionsOverlay } from './content/overlay.js';
import { handlePasskeyPageMessage } from './content/passkeyBridge.js';
import { handleSaveCaptureSubmit, handleSaveCaptureClick, restorePendingSaveBar } from './content/saveBar.js';

function init() {
    void getAutofillSettings().then((settings) => {
        state.currentSettings = settings;
    });
    onAutofillSettingsChanged((settings) => {
        state.currentSettings = settings;
    });
    void refreshOriginDefaults();
    onAutofillDefaultsChanged(() => {
        void refreshOriginDefaults();
    });

    // Listen for status updates from background
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
        if (message?.type === 'persona_status') {
            console.debug('[Persona] Status update', message.status);
            // Unlocking (or connecting) must take effect on the very next
            // focus, so drop the lookup backoff.
            state.suggestionsRetryAfterAt = 0;
            sendResponse({ ok: true });
        }

        // Handle fill command from popup/background
        if (message?.type === 'persona_do_fill') {
            handleFillCommand(message.credential);
            sendResponse({ ok: true });
        }

        if (message?.type === 'persona_popup_fill_password') {
            void requestFill(message.itemId, undefined, true);
            sendResponse({ ok: true });
        }

        // Card fill rides the same request_fill round-trip as logins; the
        // CLI marks the response with a `card` payload and no CVV.
        if (message?.type === 'persona_popup_fill_card') {
            void requestFill(message.itemId, undefined, true);
            sendResponse({ ok: true });
        }

        if (message?.type === 'persona_popup_fill_totp') {
            void requestTotp(message.itemId, undefined, true);
            sendResponse({ ok: true });
        }

        // Generated password from the popup generator: write it into the
        // password field the user focused last (or the first usable one).
        if (message?.type === 'persona_fill_generated') {
            const filled = fillGeneratedPassword(String(message.value ?? ''));
            sendResponse({ ok: true, filled });
        }

        // Fillability probe for the popup's genFill button state: answers
        // whether this page resolves a generated-password target. Boolean
        // only — no value ever crosses this boundary.
        if (message?.type === 'persona_gen_fill_probe') {
            sendResponse({ ok: true, fillable: pickGeneratedFillTarget() !== null });
        }

        // Handle show suggestions command
        if (message?.type === 'persona_show_suggestions') {
            showSuggestionsOverlay(message.suggestions);
            sendResponse({ ok: true });
        }

        // Handle open search overlay (from global keyboard shortcut)
        if (message?.type === 'persona_open_search') {
            void showSearchOverlay();
            sendResponse({ ok: true });
        }

        // Fill the best login for this page (fill_suggested global
        // shortcut): refresh suggestions once when cold (a vault unlocked
        // after page load must not need a reload), then the strongest
        // password candidate through the same requestFill path as the
        // inline menu — failure notifications included.
        if (message?.type === 'persona_fill_suggested') {
            void (async () => {
                if (state.currentSuggestions.length === 0) await fetchSuggestions();
                const best = pickBestForShortcut(state.currentSuggestions);
                if (!best) {
                    showNotification('No saved login matches this page', 'error');
                    sendResponse({ ok: false });
                    return;
                }
                await requestFill(best.item_id, undefined, true);
                sendResponse({ ok: true });
            })();
            return true;
        }

        return false;
    });

    // Observe forms and report to background
    observeForms((forms) => {
        state.currentForms = [...forms].sort((a, b) => b.score - a.score);
        chrome.runtime.sendMessage({
            type: 'persona_forms_snapshot',
            host: location.host,
            forms
        });

        // If we have login forms, fetch suggestions
        if (forms.some((f) => f.fields.some((field) => field.type === 'password' || field.type === 'totp'))) {
            void fetchSuggestions().then(() => {
                void maybeAutoFillLogin('load');
            });
        }
    });

    // Add keyboard shortcut listener
    document.addEventListener('keydown', handleKeydown);

    // Add focus listener for input fields
    document.addEventListener('focusin', handleInputFocus);
    // Track password fields for the popup generator's fill-into-page target
    document.addEventListener('focusin', trackPasswordFocus, true);

    // Ask the background whether this tab is an incognito window (the
    // content script cannot see its own tab). Incognito suppresses the
    // save bar so private-window activity never reaches the profile.
    void chrome.runtime
        .sendMessage({ type: 'persona_get_incognito' })
        .then((response) => {
            state.isIncognito = Boolean(response?.incognito);
        })
        .catch(() => {
            // Service worker unreachable: default to the permissive path —
            // fills keep working, save policy falls back to its own gates.
            state.isIncognito = false;
        });

    // Save/update bar capture (bridge protocol v4). Capture phase so
    // preventDefault()-style SPA handlers can't swallow the signal; the
    // values are read synchronously before the page can clear the fields.
    document.addEventListener('submit', handleSaveCaptureSubmit, true);
    document.addEventListener('click', handleSaveCaptureClick, true);

    // Most logins navigate, and the page holding the password is gone after
    // the redirect. The background keeps the captured proposal for this
    // exact origin, so the landing page can re-offer the bar.
    void restorePendingSaveBar();

    // WebAuthn interception requests from the MAIN-world hook (webauthnHook.ts)
    window.addEventListener('message', handlePasskeyPageMessage);

    console.debug('[Persona] Content script initialized');
}

// Start
init();
