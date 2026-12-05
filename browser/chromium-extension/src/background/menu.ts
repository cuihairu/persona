import { type SuggestionsPayload } from '../nativeBridge.js';
import { type MenuSuggestion, MENU_SUGGESTION_CAP, buildMenuEntries } from '../contextMenu.js';
import { SUGGESTIONS_KEY } from './keys.js';

// ============ Right-click menu (contextMenus) ============
// The MV3 service worker is not resident, but contextMenus entries are
// browser-global and survive worker restarts. Strategy: seed the root on
// install; on every worker start rebuild the children from the cached
// suggestion pools; after each fresh suggestions fetch, rebuild again.
// Remove-all + recreate (rather than incremental updates) sidesteps the
// duplicate-id errors a restarted worker would otherwise hit mid-flight.
interface CachedSuggestionPool {
    origin: string;
    suggestions: SuggestionsPayload;
    timestamp: number;
}

function cachedMenuSuggestions(): Promise<MenuSuggestion[]> {
    return new Promise((resolve) => {
        chrome.storage.local.get([`${SUGGESTIONS_KEY}:login`, `${SUGGESTIONS_KEY}:card`], (value) => {
            const login = value?.[`${SUGGESTIONS_KEY}:login`] as CachedSuggestionPool | undefined;
            const card = value?.[`${SUGGESTIONS_KEY}:card`] as CachedSuggestionPool | undefined;
            const items = [...(login?.suggestions?.items ?? []), ...(card?.suggestions?.items ?? [])];
            resolve(items.slice(0, MENU_SUGGESTION_CAP));
        });
    });
}

export function refreshContextMenu(entries: ReturnType<typeof buildMenuEntries>): void {
    if (!chrome.contextMenus) return;
    chrome.contextMenus.removeAll(() => {
        for (const entry of entries) {
            chrome.contextMenus.create(
                {
                    id: entry.id,
                    title: entry.title,
                    parentId: entry.parentId,
                    contexts: ['all']
                },
                () => void chrome.runtime.lastError // swallow duplicate-id races; the next rebuild wins
            );
        }
    });
}

export async function rebuildContextMenuFromCache(): Promise<void> {
    refreshContextMenu(buildMenuEntries(await cachedMenuSuggestions()));
}
