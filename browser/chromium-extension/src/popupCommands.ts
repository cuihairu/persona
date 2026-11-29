// Keyboard-shortcut panel logic for the settings face (pure logic, no
// DOM). 1Password shows the same panel under Settings → Keyboard
// shortcuts: every registered command with its live binding, sourced
// from chrome.commands.getAll so user-rebound keys render truthfully
// instead of the shipped defaults.

export interface RegisteredCommand {
    name: string;
    description?: string;
    shortcut?: string;
}

export interface CommandRow {
    /** i18n key for known commands; '' for unknown ones. */
    labelKey: string;
    /** Manifest description (or the raw name) — the fallback label. */
    label: string;
    /** Live binding; '' when the user has not set one. */
    shortcut: string;
    unset: boolean;
}

/** i18n label keys for the commands persona ships. */
export function commandLabelKey(name: string): string {
    switch (name) {
        case '_execute_action':
            return 'popupShortcutOpenPopup';
        case 'open_search':
            return 'popupShortcutOpenSearch';
        case 'fill_suggested':
            return 'popupShortcutFillSuggested';
        default:
            return '';
    }
}

/** Render rows in getAll's order (manifest order), keeping commands
 * without a binding visible — the "not set" row is the prompt to fix it
 * under chrome://extensions/shortcuts. */
export function commandRows(commands: RegisteredCommand[]): CommandRow[] {
    return commands.map((c) => ({
        labelKey: commandLabelKey(c.name),
        label: c.description ?? c.name,
        shortcut: c.shortcut ?? '',
        unset: !c.shortcut
    }));
}
