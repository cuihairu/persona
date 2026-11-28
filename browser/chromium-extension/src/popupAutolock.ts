// Auto-lock timeout presets for the popup settings face (pure logic, no
// DOM). The values are the daemon-side `security.auto_lock_timeout`
// seconds; 0 means never lock (CLI semantics). 1Password's "immediately"
// tier is deliberately absent — the daemon cannot lock faster than its
// activity check and has no zero-second representable state that isn't
// "never".

export interface AutolockPreset {
    /** Config value in seconds (0 = never lock). */
    secs: number;
    /** chrome.i18n message key for the option label. */
    labelKey: string;
}

/** Presets in display order (1Password tiers minus "immediately"). */
export const AUTOLOCK_PRESETS: readonly AutolockPreset[] = [
    { secs: 60, labelKey: 'popupAutolock1Minute' },
    { secs: 300, labelKey: 'popupAutolock5Minutes' },
    { secs: 900, labelKey: 'popupAutolock15Minutes' },
    { secs: 3600, labelKey: 'popupAutolock1Hour' },
    { secs: 0, labelKey: 'popupAutolockNever' }
];

/** Preset whose secs matches the given config value, or undefined for
 * unknown daemon-side values (custom config edits) — the caller keeps
 * such a select untouched rather than silently snapping to a tier. */
export function presetForSecs(secs: number): AutolockPreset | undefined {
    return AUTOLOCK_PRESETS.find((p) => p.secs === secs);
}
