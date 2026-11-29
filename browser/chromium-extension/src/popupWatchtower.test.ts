/**
 * Watchtower card rendering: count chips per bucket, collapsed hit list
 * with severity-sorted rows, expand toggle, and click-through to the item
 * detail. Pure render — the only side effect is the onOpen callback.
 */

import { renderWatchtower, watchtowerRows, type WatchtowerIssue, type WatchtowerReport } from './popupWatchtower.js';

const EN_STRINGS: Record<string, string> = {
    popupWatchtowerWeak: 'Weak',
    popupWatchtowerReused: 'Reused',
    popupWatchtowerNoTotp: 'No 2FA',
    popupWatchtowerStale: 'Stale',
    popupWatchtowerInsecure: 'Unsecure sites',
    popupWatchtowerBreached: 'Breached',
    popupWatchtowerCheckUnavailable: 'Breach check unavailable right now — showing the offline scan.',
    popupWatchtowerUnavailable: 'Scan unavailable',
    popupWatchtowerAllClear: 'No issues found.',
    popupWatchtowerShow: 'Show issues',
    popupWatchtowerHide: 'Hide issues'
};

function issue(partial: Partial<WatchtowerIssue>): WatchtowerIssue {
    return {
        item_id: 'itm-' + Math.random().toString(36).slice(2),
        name: 'item',
        severity: 'low',
        detail: 'fact',
        ...partial
    };
}

const REPORT: WatchtowerReport = {
    scanned_at: '2026-11-28T00:00:00+00:00',
    total_credentials: 5,
    weak: [issue({ name: 'Blog admin', severity: 'high', detail: 'scores 0/4', score: 0 })],
    reused: [
        issue({ name: 'Repo admin', severity: 'high', detail: 'shared by 2', group_size: 2 }),
        issue({ name: 'Repo forum', severity: 'high', detail: 'shared by 2', group_size: 2 })
    ],
    no_totp: [issue({ name: 'Repo admin', severity: 'low', detail: 'github.com offers 2FA', site: 'github.com' })],
    stale: [],
    insecure: [issue({ name: 'Intranet login', severity: 'medium', detail: 'intranet.example.net rides HTTP', site: 'intranet.example.net' })]
};

describe('watchtowerRows', () => {
    it('merges buckets with severity ordering and name tiebreak', () => {
        const rows = watchtowerRows(REPORT);
        expect(rows).toHaveLength(5);
        expect(rows.every((r) => ['high', 'medium', 'low'].includes(r.issue.severity))).toBe(true);
        // high before low; equal severity sorts by name
        const severities = rows.map((r) => r.issue.severity);
        expect(severities.indexOf('high')).toBeLessThan(severities.lastIndexOf('low'));
        const names = rows.filter((r) => r.issue.severity === 'high').map((r) => r.issue.name);
        expect(names).toEqual([...names].sort());
    });

    it('keeps the breached bucket out of an offline report', () => {
        const offline: WatchtowerReport = {
            ...REPORT,
            weak: [],
            reused: [],
            no_totp: [],
            stale: [],
            insecure: [],
            breached: [issue({ name: 'Should not appear', severity: 'high' })],
            breach_status: 'skipped'
        };
        expect(watchtowerRows(offline)).toHaveLength(0);
        // absent breach_status (old daemon) behaves the same
        const { breach_status: _dropped, ...oldDaemon } = offline;
        expect(watchtowerRows(oldDaemon as WatchtowerReport)).toHaveLength(0);
    });

    it('merges breached hits once a check has run', () => {
        const checked: WatchtowerReport = {
            ...REPORT,
            breach_status: 'checked',
            breached: [issue({ name: 'Repo admin', severity: 'high', detail: 'seen in 3730471 breaches', breach_count: 3730471 })]
        };
        const rows = watchtowerRows(checked);
        const breached = rows.filter((r) => r.bucket.key === 'breached');
        expect(breached).toHaveLength(1);
        expect(breached[0].issue.breach_count).toBe(3730471);
    });
});

describe('renderWatchtower', () => {
    let onOpen: jest.Mock;

    beforeEach(() => {
        document.body.innerHTML = '';
        onOpen = jest.fn();
        (globalThis as { chrome?: unknown }).chrome = {
            i18n: { getMessage: (key: string) => EN_STRINGS[key] ?? '' }
        };
    });

    afterEach(() => {
        delete (globalThis as { chrome?: unknown }).chrome;
    });

    function render(report: WatchtowerReport | null): HTMLElement {
        const container = document.createElement('div');
        document.body.appendChild(container);
        renderWatchtower(container, report, { onOpen });
        return container;
    }

    it('renders the unavailable placeholder for a null report', () => {
        const el = render(null);
        expect(el.querySelector('.empty')?.textContent).toBe('Scan unavailable');
        expect(el.querySelector('.wt-chips')).toBeNull();
    });

    it('renders one count chip per bucket with the bucket counts', () => {
        const el = render(REPORT);
        const chips = Array.from(el.querySelectorAll('.wt-chips .chip'));
        expect(chips.map((c) => c.textContent)).toEqual([
            'Weak 1',
            'Reused 2',
            'No 2FA 1',
            'Stale 0',
            'Unsecure sites 1'
        ]);
        expect(chips[3].classList.contains('dim')).toBe(true);
    });

    it('shows the breached chip only when a check has run', () => {
        const offline = render(REPORT);
        const offlineLabels = Array.from(offline.querySelectorAll('.wt-chips .chip')).map((c) => c.textContent);
        expect(offlineLabels.some((t) => t?.startsWith('Breached'))).toBe(false);

        const checked: WatchtowerReport = {
            ...REPORT,
            breach_status: 'checked',
            breached: [issue({ name: 'Repo admin', severity: 'high', detail: 'seen in breaches', breach_count: 42 })]
        };
        const el = render(checked);
        const labels = Array.from(el.querySelectorAll('.wt-chips .chip')).map((c) => c.textContent);
        expect(labels).toEqual(['Weak 1', 'Reused 2', 'No 2FA 1', 'Stale 0', 'Unsecure sites 1', 'Breached 1']);
    });

    it('notes an unavailable check instead of reading as all-clear', () => {
        const el = render({ ...REPORT, weak: [], reused: [], no_totp: [], stale: [], insecure: [], breach_status: 'unavailable', breached: [] });
        const notes = Array.from(el.querySelectorAll('.empty')).map((n) => n.textContent);
        expect(notes).toContain('Breach check unavailable right now — showing the offline scan.');
    });

    it('keeps the hit list collapsed until the toggle opens it', () => {
        const el = render(REPORT);
        const list = el.querySelector('.itemlist') as HTMLElement;
        expect(list.hidden).toBe(true);
        const toggle = el.querySelector('.wt-toggle') as HTMLButtonElement;
        expect(toggle.textContent).toContain('Show issues (5)');
        toggle.click();
        expect(list.hidden).toBe(false);
        expect(toggle.getAttribute('aria-expanded')).toBe('true');
        expect(toggle.textContent).toBe('Hide issues');
    });

    it('renders severity-sorted item rows with glyph, label and tail', () => {
        const el = render(REPORT);
        const toggle = el.querySelector('.wt-toggle') as HTMLButtonElement;
        toggle.click();
        const rows = Array.from(el.querySelectorAll('.item'));
        expect(rows).toHaveLength(5);
        const first = rows[0];
        expect(first.querySelector('.glyph')?.textContent).toBe('W');
        expect(first.querySelector('.meta .t')?.textContent).toBe('Blog admin');
        expect(first.querySelector('.meta .s')?.textContent).toContain('Weak · scores 0/4');
        expect(first.querySelector('.tail')?.textContent).toBe('high');
    });

    it('routes row clicks to onOpen with the underlying issue', () => {
        const el = render(REPORT);
        (el.querySelector('.wt-toggle') as HTMLButtonElement).click();
        const row = el.querySelector('[data-bucket="no_totp"]') as HTMLButtonElement;
        expect(row.dataset.itemId).toBe(REPORT.no_totp[0].item_id);
        row.click();
        expect(onOpen).toHaveBeenCalledTimes(1);
        expect(onOpen).toHaveBeenCalledWith(REPORT.no_totp[0]);
    });

    it('drills down to one bucket on chip click and restores on second click', () => {
        const el = render(REPORT);
        const chips = Array.from(el.querySelectorAll('.wt-chips .chip')) as HTMLButtonElement[];
        const list = el.querySelector('.itemlist') as HTMLElement;
        const toggle = el.querySelector('.wt-toggle') as HTMLButtonElement;

        // filter to the reused bucket
        chips[1].click();
        expect(list.hidden).toBe(false);
        let rows = Array.from(el.querySelectorAll('.item'));
        expect(rows).toHaveLength(2);
        expect(rows.every((r) => r.getAttribute('data-bucket') === 'reused')).toBe(true);
        expect(toggle.textContent).toContain('Show issues (2)');
        expect(chips[1].getAttribute('aria-pressed')).toBe('true');

        // second click clears the filter: every row returns
        chips[1].click();
        rows = Array.from(el.querySelectorAll('.item'));
        expect(rows).toHaveLength(5);
        expect(chips[1].getAttribute('aria-pressed')).toBe('false');
    });

    it('shows a zero note for a filtered empty bucket', () => {
        const el = render(REPORT);
        const chips = Array.from(el.querySelectorAll('.wt-chips .chip')) as HTMLButtonElement[];
        const list = el.querySelector('.itemlist') as HTMLElement;
        chips[3].click(); // Stale 0 (dim chip)
        expect(list.hidden).toBe(false);
        expect(list.querySelector('.empty')?.textContent).toBe('Stale: 0');
        expect(((el.querySelector('.wt-toggle') as HTMLButtonElement).hidden)).toBe(true);
    });

    it('renders the insecure bucket with the ! glyph and site key', () => {
        const el = render(REPORT);
        (el.querySelector('.wt-toggle') as HTMLButtonElement).click();
        const row = el.querySelector('[data-bucket="insecure"]') as HTMLElement;
        expect(row.querySelector('.glyph')?.textContent).toBe('!');
        expect(row.querySelector('.meta .s')?.textContent).toContain('Unsecure sites · intranet.example.net rides HTTP');
        expect(row.querySelector('.tail')?.textContent).toBe('medium');
    });

    it('renders the all-clear line when every bucket is empty', () => {
        const clean: WatchtowerReport = {
            scanned_at: '2026-11-28T00:00:00+00:00',
            total_credentials: 3,
            weak: [],
            reused: [],
            no_totp: [],
            stale: [],
            insecure: []
        };
        const el = render(clean);
        expect(el.querySelector('.empty')?.textContent).toBe('No issues found.');
        expect(el.querySelector('.wt-toggle')).toBeNull();
    });
});
