import { isWeakMatch } from "../popupFilter.js";
import { getAutofillDefaultsForOrigin, setAutofillDefaultsForOrigin, type OriginAutofillDefaults } from "../autofillDefaults.js";
import { contextHintLine, suggestionMetaLine } from "../autofillUx.js";

export function setupSuggestions() {
    const autofillStatusEl = document.getElementById('autofillStatus');

    const suggestionsEl = document.getElementById('suggestions');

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

    return { refreshAutofill, getActiveTabOrigin };
}
