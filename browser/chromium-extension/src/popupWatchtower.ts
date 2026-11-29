/**
 * Watchtower card: the popup face of the vault health scan. Three count
 * chips (weak / reused / no 2FA) summarize the report; expanding reveals
 * the hit rows, each one an .item that opens the item's detail pane.
 *
 * The report is metadata-only by protocol — item ids, names and issue
 * facts, never secret material — so rendering it is safe at any trust
 * level. All strings ride chrome.i18n; all side effects arrive through
 * the onOpen callback so tests can stub them.
 */

export interface WatchtowerIssue {
    item_id: string;
    name: string;
    severity: 'high' | 'medium' | 'low';
    detail: string;
    score?: number;
    group_size?: number;
    site?: string;
    days?: number;
    /** BreachedPassword only: how many corpus breaches contain the secret. */
    breach_count?: number;
}

export interface WatchtowerReport {
    scanned_at: string;
    total_credentials: number;
    weak: WatchtowerIssue[];
    reused: WatchtowerIssue[];
    no_totp: WatchtowerIssue[];
    stale: WatchtowerIssue[];
    /** stored site URLs riding plain HTTP ("unsecure website" rule) */
    insecure: WatchtowerIssue[];
    /** check_breaches only: entries whose secret appears in the breach corpus */
    breached?: WatchtowerIssue[];
    /** `skipped` (offline scan) | `checked` | `unavailable`; absent on old daemons */
    breach_status?: string;
}

export interface WatchtowerActions {
    /** a hit row was clicked — open that item in the detail pane */
    onOpen(issue: WatchtowerIssue): void;
}

type Bucket = 'weak' | 'reused' | 'no_totp' | 'stale' | 'insecure' | 'breached';

interface BucketSpec {
    key: Bucket;
    labelKey: string;
    glyph: string;
}

const BUCKETS: BucketSpec[] = [
    { key: 'weak', labelKey: 'popupWatchtowerWeak', glyph: 'W' },
    { key: 'reused', labelKey: 'popupWatchtowerReused', glyph: 'R' },
    { key: 'no_totp', labelKey: 'popupWatchtowerNoTotp', glyph: '2' },
    { key: 'stale', labelKey: 'popupWatchtowerStale', glyph: 'S' },
    { key: 'insecure', labelKey: 'popupWatchtowerInsecure', glyph: '!' },
    { key: 'breached', labelKey: 'popupWatchtowerBreached', glyph: 'B' }
];

/**
 * The buckets a given report advertises. The breached chip only appears
 * once a breach check actually ran (`breach_status: "checked"`) — the
 * offline scan must not look like it certified anything about breaches.
 */
function bucketsFor(report: WatchtowerReport): BucketSpec[] {
    if (report.breach_status === 'checked') return BUCKETS;
    return BUCKETS.filter((b) => b.key !== 'breached');
}

function msg(key: string): string {
    try {
        return chrome.i18n.getMessage(key) || '';
    } catch {
        return '';
    }
}

/** Merge the buckets into display rows, weakest severity first. */
export function watchtowerRows(report: WatchtowerReport): Array<{ issue: WatchtowerIssue; bucket: BucketSpec }> {
    const rows: Array<{ issue: WatchtowerIssue; bucket: BucketSpec }> = [];
    for (const bucket of bucketsFor(report)) {
        // `?? []`: older bridge daemons predate newer buckets — a missing
        // bucket degrades to empty, never a render crash
        for (const issue of report[bucket.key] ?? []) {
            rows.push({ issue, bucket });
        }
    }
    const weight = { high: 0, medium: 1, low: 2 } as const;
    rows.sort((a, b) => weight[a.issue.severity] - weight[b.issue.severity] || a.issue.name.localeCompare(b.issue.name));
    return rows;
}

/**
 * Render the Watchtower card body. `report === null` renders the
 * placeholder line (scan unavailable / not connected); a non-empty report
 * renders chips plus the (collapsed) hit list with an expand toggle.
 */
export function renderWatchtower(
    container: HTMLElement,
    report: WatchtowerReport | null,
    actions: WatchtowerActions
): void {
    container.textContent = '';

    if (!report) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = msg('popupWatchtowerUnavailable');
        container.appendChild(empty);
        return;
    }

    // Drill-down state (1P Watchtower semantics): a bucket chip filters the
    // hit list to that bucket alone; clicking it again clears the filter.
    // null = show every bucket's rows.
    let activeBucket: Bucket | null = null;

    const chips = document.createElement('div');
    chips.className = 'wt-chips';
    let list: HTMLElement | null = null;
    let toggle: HTMLButtonElement | null = null;

    const setExpanded = (expanded: boolean) => {
        if (list) list.hidden = !expanded;
        if (toggle) toggle.setAttribute('aria-expanded', String(expanded));
    };

    const renderList = (): void => {
        if (!list) return;
        const rows = watchtowerRows(report);
        const filtered = activeBucket ? rows.filter((r) => r.bucket.key === activeBucket) : rows;
        list.textContent = '';
        if (toggle) {
            toggle.hidden = filtered.length === 0;
            toggle.textContent = `${msg('popupWatchtowerShow')} (${filtered.length})`;
        }
        for (const { issue, bucket } of filtered) {
            const row = document.createElement('button');
            row.className = 'item';
            row.type = 'button';
            row.dataset.itemId = issue.item_id;
            row.dataset.bucket = bucket.key;

            const glyph = document.createElement('div');
            glyph.className = 'glyph';
            glyph.textContent = bucket.glyph;
            row.appendChild(glyph);

            const meta = document.createElement('div');
            meta.className = 'meta';
            const t = document.createElement('div');
            t.className = 't';
            t.textContent = issue.name;
            meta.appendChild(t);
            const s = document.createElement('div');
            s.className = 's';
            s.textContent = `${msg(bucket.labelKey)} · ${issue.detail}`;
            meta.appendChild(s);
            row.appendChild(meta);

            const tail = document.createElement('div');
            tail.className = 'tail';
            tail.textContent = issue.severity;
            row.appendChild(tail);

            row.addEventListener('click', () => actions.onOpen(issue));
            list.appendChild(row);
        }

        if (filtered.length === 0) {
            // a filtered bucket with no hits (or an all-clear report)
            const emptyNote = document.createElement('div');
            emptyNote.className = 'empty';
            emptyNote.textContent = activeBucket
                ? `${msg(BUCKETS.find((b) => b.key === activeBucket)?.labelKey ?? '')}: 0`
                : msg('popupWatchtowerAllClear');
            list.appendChild(emptyNote);
            list.hidden = false;
            if (toggle) toggle.hidden = true;
        }
    };

    for (const bucket of bucketsFor(report)) {
        const count = (report[bucket.key] ?? []).length;
        const chip = document.createElement('button');
        chip.className = 'chip';
        chip.type = 'button';
        if (count === 0) chip.classList.add('dim');
        chip.textContent = `${msg(bucket.labelKey)} ${count}`;
        chip.setAttribute('aria-label', `${msg(bucket.labelKey)}: ${count}`);
        chip.addEventListener('click', () => {
            activeBucket = activeBucket === bucket.key ? null : bucket.key;
            for (const other of chips.querySelectorAll('button')) {
                other.setAttribute('aria-pressed', String(other === chip && activeBucket !== null));
            }
            setExpanded(true);
            renderList();
        });
        chips.appendChild(chip);
    }
    container.appendChild(chips);

    // An opted-in breach check the daemon could not run (checker
    // construction failed): say so instead of letting an offline report
    // read as "no breaches found".
    if (report.breach_status === 'unavailable') {
        const note = document.createElement('div');
        note.className = 'empty';
        note.textContent = msg('popupWatchtowerCheckUnavailable');
        container.appendChild(note);
    }

    const rows = watchtowerRows(report);
    if (rows.length === 0) {
        const clean = document.createElement('div');
        clean.className = 'empty';
        clean.textContent = msg('popupWatchtowerAllClear');
        container.appendChild(clean);
        return;
    }

    toggle = document.createElement('button');
    toggle.className = 'action secondary wt-toggle';
    toggle.type = 'button';
    toggle.setAttribute('aria-expanded', 'false');
    toggle.textContent = `${msg('popupWatchtowerShow')} (${rows.length})`;
    toggle.addEventListener('click', () => {
        const expanded = toggle?.getAttribute('aria-expanded') !== 'true';
        setExpanded(expanded);
        if (toggle) toggle.textContent = expanded
            ? msg('popupWatchtowerHide') ?? ''
            : `${msg('popupWatchtowerShow')} (${rows.length})`;
    });
    container.appendChild(toggle);

    list = document.createElement('div');
    list.className = 'itemlist';
    list.hidden = true;
    container.appendChild(list);
    renderList();
}
