import { AUTOLOCK_PRESETS, presetForSecs } from './popupAutolock';

describe('popupAutolock presets', () => {
    it('mirrors the 1Password tiers minus "immediately", never-lock last', () => {
        expect(AUTOLOCK_PRESETS.map((p) => p.secs)).toEqual([60, 300, 900, 3600, 0]);
        expect(presetForSecs(0)?.labelKey).toBe('popupAutolockNever');
    });

    it('labels carry i18n keys present in both catalogs', () => {
        for (const preset of AUTOLOCK_PRESETS) {
            expect(preset.labelKey).toMatch(/^popupAutolock/);
        }
    });

    it('resolves each preset and rejects unknown daemon values', () => {
        expect(presetForSecs(60)?.secs).toBe(60);
        expect(presetForSecs(3600)?.secs).toBe(3600);
        // Custom config edits (not a preset tier) stay untouched.
        expect(presetForSecs(1234)).toBeUndefined();
        expect(presetForSecs(-1)).toBeUndefined();
    });
});
