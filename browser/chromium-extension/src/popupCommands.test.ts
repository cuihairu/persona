import { commandLabelKey, commandRows, type RegisteredCommand } from './popupCommands';

describe('popupCommands panel', () => {
    const commands: RegisteredCommand[] = [
        { name: '_execute_action', description: 'Open the Persona popup', shortcut: 'Ctrl+Shift+X' },
        { name: 'open_search', description: 'Open Persona mini search', shortcut: 'Ctrl+Shift+Y' },
        { name: 'fill_suggested', description: 'Fill the suggested login for this page', shortcut: 'Ctrl+Shift+L' }
    ];

    it('maps shipped commands to i18n label keys', () => {
        expect(commandLabelKey('_execute_action')).toBe('popupShortcutOpenPopup');
        expect(commandLabelKey('open_search')).toBe('popupShortcutOpenSearch');
        expect(commandLabelKey('fill_suggested')).toBe('popupShortcutFillSuggested');
        expect(commandLabelKey('something_new')).toBe('');
    });

    it('renders rows in getAll order with live bindings', () => {
        const rows = commandRows(commands);
        expect(rows.map((r) => r.labelKey)).toEqual([
            'popupShortcutOpenPopup',
            'popupShortcutOpenSearch',
            'popupShortcutFillSuggested'
        ]);
        expect(rows.map((r) => r.shortcut)).toEqual(['Ctrl+Shift+X', 'Ctrl+Shift+Y', 'Ctrl+Shift+L']);
        expect(rows.every((r) => !r.unset)).toBe(true);
    });

    it('keeps user-rebound keys instead of manifest defaults', () => {
        const rows = commandRows([{ ...commands[2], shortcut: 'Ctrl+Shift+9' }]);
        expect(rows[0].shortcut).toBe('Ctrl+Shift+9');
    });

    it('marks missing bindings unset and falls back to the description', () => {
        const rows = commandRows([
            { name: 'fill_suggested', description: 'Fill the suggested login for this page' },
            { name: 'exotic', shortcut: 'Ctrl+Shift+K' }
        ]);
        expect(rows[0].unset).toBe(true);
        expect(rows[0].shortcut).toBe('');
        expect(rows[0].label).toBe('Fill the suggested login for this page');
        // unknown command: no i18n key, description fallback then raw name
        expect(rows[1].labelKey).toBe('');
        expect(rows[1].unset).toBe(false);
        const bare = commandRows([{ name: 'name_only' }]);
        expect(bare[0].label).toBe('name_only');
    });
});
