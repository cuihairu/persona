import { activatableRows, steppedIndex, isNavKey, type NavRow } from "../popupNav.js";
import type { setupVaultList } from "./vaultList.js";

export function setConsoleMode(on: boolean): void {
    document.body.classList.toggle('mode-console', on);
    document.getElementById('consoleBtn')?.setAttribute('aria-pressed', on ? 'true' : 'false');
}

export function setupShell(
    searchInput: HTMLInputElement | null,
    { vaultSection, applyVaultFilters, refreshKindBar, refreshForSearch }: Pick<
        ReturnType<typeof setupVaultList>, "vaultSection" | "applyVaultFilters" | "refreshKindBar" | "refreshForSearch"
    >
) {
    let navList: (NavRow & { el: HTMLElement })[] = [];

    let navIndex = -1;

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
            refreshForSearch(q);
        });

        refreshKindBar([]);
        applyVaultFilters();

        // open-into-search: the popup's primary action is finding a credential
        // (mirrors the reference managers' open-to-search behavior)
        searchInput.focus({ preventScroll: true });
    }
}
