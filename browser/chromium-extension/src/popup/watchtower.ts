import { type DetailTarget } from "../popupDetail.js";
import { renderWatchtower, type WatchtowerIssue, type WatchtowerReport } from "../popupWatchtower.js";

export function setupWatchtower({ showDetail }: { showDetail: (target: DetailTarget) => void }) {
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

    return { refreshWatchtower };
}
