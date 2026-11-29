import { buildSshKeyEditRequest, sshKeyPrefill, type SshKeyEditPrefill } from './sshKeyForm.js';

describe('buildSshKeyEditRequest', () => {
    const prefill: SshKeyEditPrefill = {
        title: 'Build server',
        publicKey: 'ssh-ed25519 AAAAold',
        keyType: 'ed25519'
    };

    it('emits nothing when nothing changed', () => {
        const r = buildSshKeyEditRequest(prefill, 'Build server', {
            publicKey: 'ssh-ed25519 AAAAold',
            keyType: 'ed25519'
        });
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(false);
        expect(r.title).toBeUndefined();
        expect(r.data).toBeUndefined();
    });

    it('a public-key edit sends the keep-signal data block', () => {
        const r = buildSshKeyEditRequest(prefill, 'Build server', {
            publicKey: 'ssh-ed25519 AAAAnew',
            keyType: 'ed25519'
        });
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBeUndefined();
        expect(r.data).toEqual({
            SshKey: {
                private_key: '',
                public_key: 'ssh-ed25519 AAAAnew',
                key_type: 'ed25519',
                passphrase: null
            }
        });
    });

    it('sends only the title block when just the title changed', () => {
        const r = buildSshKeyEditRequest(prefill, 'Renamed', {
            publicKey: 'ssh-ed25519 AAAAold',
            keyType: 'ed25519'
        });
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.changed).toBe(true);
        expect(r.title).toBe('Renamed');
        expect(r.data).toBeUndefined();
    });

    it('trims both fields', () => {
        const r = buildSshKeyEditRequest(prefill, 'Build server', {
            publicKey: '  ssh-ed25519 AAAAnew  ',
            keyType: ' ed25519 '
        });
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect((r.data!.SshKey as Record<string, string>).public_key).toBe('ssh-ed25519 AAAAnew');
    });

    it('rejects an empty title', () => {
        expect(buildSshKeyEditRequest(prefill, '', { publicKey: 'x', keyType: 'y' }).ok).toBe(false);
    });
});

describe('sshKeyPrefill', () => {
    it('maps the native wire block to form fields', () => {
        expect(
            sshKeyPrefill({ key_type: 'ed25519', public_key: 'ssh-ed25519 AAAAold' })
        ).toEqual({ title: '', publicKey: 'ssh-ed25519 AAAAold', keyType: 'ed25519' });
    });
});
