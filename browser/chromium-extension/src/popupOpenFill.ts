// Open & Fill (1Password parity): open the item's website in a new tab,
// wait for the page to load, then ride the existing context-menu fill
// relay (persona_popup_fill_* → content requestFill) so the fill engine,
// form scanning and two-step login steps are the ones already proven on
// real pages. Pure orchestration with injected tab APIs — jest covers
// the order and the failure paths, the CDP demo covers the real click.

export type OpenFillKind = 'password' | 'card' | 'totp';

/** Same mapping the context-menu fill uses in background.ts. */
export const FILL_MESSAGE_TYPES: Record<OpenFillKind, string> = {
    password: 'persona_popup_fill_password',
    card: 'persona_popup_fill_card',
    totp: 'persona_popup_fill_totp'
};

export function fillMessageTypeFor(kind: OpenFillKind): string {
    return FILL_MESSAGE_TYPES[kind];
}

/** Detail credential types (cloud PascalCase or wire lowercase) → the
 * fill relay kind. Unknown/absent = password (the dominant case). */
export function openFillKindFor(credentialType: string | undefined): OpenFillKind {
    const t = (credentialType ?? '').toLowerCase();
    if (t.includes('card')) return 'card';
    if (t.includes('totp') || t.includes('twofactor') || t.includes('two_factor')) return 'totp';
    return 'password';
}

export interface TabUpdateApi {
    addUpdateListener(cb: (tabId: number, info: { status?: string }) => void): void;
    removeUpdateListener(cb: (tabId: number, info: { status?: string }) => void): void;
}

/** Resolve when the tab reports a completed load; reject after
 * timeoutMs so a hung page can't wedge the popup open forever. */
export function waitForTabComplete(
    tabId: number,
    timeoutMs: number,
    api: TabUpdateApi
): Promise<void> {
    return new Promise((resolve, reject) => {
        const cleanup = () => {
            clearTimeout(timer);
            api.removeUpdateListener(listener);
        };
        const timer = setTimeout(() => {
            cleanup();
            reject(new Error('tab load timed out'));
        }, timeoutMs);
        const listener = (id: number, info: { status?: string }) => {
            if (id === tabId && info.status === 'complete') {
                cleanup();
                resolve();
            }
        };
        api.addUpdateListener(listener);
    });
}

export interface OpenFillDeps {
    createTab(url: string): Promise<{ id?: number } | null>;
    waitForTabComplete(tabId: number): Promise<void>;
    sendMessage(tabId: number, message: unknown): Promise<unknown>;
}

export type OpenFillResult =
    | { ok: true; tabId: number }
    | { ok: false; error: string };

/**
 * Open `url` in a new active tab, wait for its load, then send the
 * item-specific fill command to that tab's content script. The popup
 * usually closes at `active: true` — page-side success/error
 * notifications come from the content script itself.
 */
export async function openAndFill(
    opts: { url?: string; itemId: string; credentialType?: string },
    deps: OpenFillDeps
): Promise<OpenFillResult> {
    if (!opts.url || !opts.url.trim()) {
        return { ok: false, error: 'no website url on this item' };
    }
    let tab: { id?: number } | null;
    try {
        tab = await deps.createTab(opts.url.trim());
    } catch (e) {
        return { ok: false, error: `tab create failed: ${String(e)}` };
    }
    if (!tab || typeof tab.id !== 'number') {
        return { ok: false, error: 'tab closed before load' };
    }
    try {
        await deps.waitForTabComplete(tab.id);
    } catch {
        return { ok: false, error: 'tab load timed out' };
    }
    try {
        await deps.sendMessage(tab.id, {
            type: fillMessageTypeFor(openFillKindFor(opts.credentialType)),
            itemId: opts.itemId
        });
    } catch (e) {
        return { ok: false, error: `fill relay failed: ${String(e)}` };
    }
    return { ok: true, tabId: tab.id };
}
