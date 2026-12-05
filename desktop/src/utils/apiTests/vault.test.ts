import { setupMocks, mockInvoke } from './shared';
import { personaAPI } from '../api';

describe('api vault', () => {
  setupMocks();

  it('deleteIdentity uses identity_id argument', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: true });

    await personaAPI.deleteIdentity('abc');
    expect(mockInvoke).toHaveBeenCalledWith('delete_identity', { identity_id: 'abc' });
  });

  it('active identity commands map to tauri invokes', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.getActiveIdentity();
    expect(mockInvoke).toHaveBeenCalledWith('get_active_identity');

    await personaAPI.setActiveIdentity('id-1');
    expect(mockInvoke).toHaveBeenCalledWith('set_active_identity', { identity_id: 'id-1' });

    await personaAPI.clearActiveIdentity();
    expect(mockInvoke).toHaveBeenCalledWith('clear_active_identity');
  });

  it('identity CRUD methods', async () => {
    // Omitting the optional description field is fine (a missing serde Option key is None)
    await personaAPI.createIdentity({
      name: 'n',
      identity_type: 'personal',
    });
    expect(mockInvoke).toHaveBeenCalledWith('create_identity', {
      request: { name: 'n', identity_type: 'personal' },
    });

    await personaAPI.updateIdentity({ id: 'i1', name: 'n2' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('update_identity', {
      request: { id: 'i1', name: 'n2' },
    });

    await personaAPI.getIdentities();
    expect(mockInvoke).toHaveBeenCalledWith('get_identities');

    await personaAPI.getIdentity('i1');
    expect(mockInvoke).toHaveBeenCalledWith('get_identity', { id: 'i1' });
  });

  it('credential methods', async () => {
    await personaAPI.createCredential({ identity_id: 'i1' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('create_credential', {
      request: { identity_id: 'i1' },
    });

    await personaAPI.getCredentialsForIdentity('i1');
    expect(mockInvoke).toHaveBeenCalledWith('get_credentials_for_identity', { identity_id: 'i1' });

    await personaAPI.getCredentialData('c1');
    expect(mockInvoke).toHaveBeenCalledWith('get_credential_data', { credential_id: 'c1' });

    await personaAPI.getTotpCode('c1');
    expect(mockInvoke).toHaveBeenCalledWith('get_totp_code', { credential_id: 'c1' });

    await personaAPI.searchCredentials('git');
    expect(mockInvoke).toHaveBeenCalledWith('search_credentials', { query: 'git' });

    await personaAPI.generatePassword(20, false);
    expect(mockInvoke).toHaveBeenCalledWith('generate_password', { length: 20, include_symbols: false });

    await personaAPI.generatePasswordAdvanced({
      length: 24,
      include_lowercase: true,
      include_uppercase: true,
      include_numbers: true,
      include_symbols: false,
      pronounceable: true,
      count: 3,
    });
    expect(mockInvoke).toHaveBeenCalledWith('generate_password_advanced', {
      length: 24,
      include_lowercase: true,
      include_uppercase: true,
      include_numbers: true,
      include_symbols: false,
      pronounceable: true,
      count: 3,
    });

    await personaAPI.getStatistics();
    expect(mockInvoke).toHaveBeenCalledWith('get_statistics');

    await personaAPI.toggleCredentialFavorite('c1');
    expect(mockInvoke).toHaveBeenCalledWith('toggle_credential_favorite', { credential_id: 'c1' });

    await personaAPI.fetchCredentialFavicon('c1');
    expect(mockInvoke).toHaveBeenCalledWith('fetch_credential_favicon', { credential_id: 'c1' });

    await personaAPI.getFavicons(['a.com', 'b.com']);
    expect(mockInvoke).toHaveBeenCalledWith('get_favicons', { hosts: ['a.com', 'b.com'] });

    await personaAPI.getCredentialHistory('c1');
    expect(mockInvoke).toHaveBeenCalledWith('get_credential_history', { credential_id: 'c1' });

    await personaAPI.restoreCredentialVersion('c1', 3);
    expect(mockInvoke).toHaveBeenCalledWith('restore_credential_version', {
      credential_id: 'c1',
      version: 3,
    });

    await personaAPI.listAttachments('c1');
    expect(mockInvoke).toHaveBeenCalledWith('list_attachments', { credential_id: 'c1' });

    await personaAPI.attachFileToCredential('c1', '/tmp/f.bin', true);
    expect(mockInvoke).toHaveBeenCalledWith('attach_file_to_credential', {
      credential_id: 'c1',
      file_path: '/tmp/f.bin',
      encrypt: true,
    });

    await personaAPI.saveAttachmentToFile('a1', '/tmp/out.bin');
    expect(mockInvoke).toHaveBeenCalledWith('save_attachment_to_file', {
      attachment_id: 'a1',
      output_path: '/tmp/out.bin',
    });

    await personaAPI.deleteAttachment('a1');
    expect(mockInvoke).toHaveBeenCalledWith('delete_attachment', { attachment_id: 'a1' });

    await personaAPI.deleteCredential('c1');
    expect(mockInvoke).toHaveBeenCalledWith('delete_credential', { credential_id: 'c1' });
  });

  it('credential update methods wrap requests', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.updateCredential({ id: 'c-1' } as never);
    expect(mockInvoke).toHaveBeenLastCalledWith('update_credential', { request: { id: 'c-1' } });

    await personaAPI.updateCredentialData({ id: 'c-1' } as never);
    expect(mockInvoke).toHaveBeenLastCalledWith('update_credential_data', { request: { id: 'c-1' } });
  });

  // The SERVICE_LOCKED guided-unlock gate: under the lazy auto-lock race, an operation must not be dead-ended
  describe('SERVICE_LOCKED unlock gate', () => {
    const lockedEnvelope = {
      success: false,
      data: null,
      error: 'Authentication failed: Session is auto-locked',
      error_code: 'SERVICE_LOCKED',
    };

    // Simulates the App layer listening for persona:need-unlock and settling it with a given result
    const listenUnlockGate = (outcome: boolean) => {
      const listener = (e: Event) => {
        const detail = (e as CustomEvent).detail as { resolve: (ok: boolean) => void };
        window.removeEventListener('persona:need-unlock', listener);
        detail.resolve(outcome);
      };
      window.addEventListener('persona:need-unlock', listener);
    };

    it('retries the original command after the gate unlocks', async () => {
      mockInvoke
        .mockResolvedValueOnce(lockedEnvelope)
        .mockResolvedValueOnce({ success: true, data: ['key'] });

      listenUnlockGate(true);
      const res = await personaAPI.getSshKeys();

      expect(mockInvoke).toHaveBeenCalledTimes(2);
      expect(mockInvoke).toHaveBeenNthCalledWith(1, 'get_ssh_keys');
      expect(mockInvoke).toHaveBeenNthCalledWith(2, 'get_ssh_keys');
      expect(res).toEqual({ success: true, data: ['key'] });
    });

    it('returns the locked error untouched when the user cancels', async () => {
      mockInvoke.mockResolvedValueOnce(lockedEnvelope);

      listenUnlockGate(false);
      const res = await personaAPI.getSshKeys();

      expect(mockInvoke).toHaveBeenCalledTimes(1);
      expect(res).toEqual(lockedEnvelope);
    });

    it('does not gate unlock/status commands (no recursion)', async () => {
      mockInvoke.mockResolvedValueOnce(lockedEnvelope);

      await personaAPI.isServiceUnlocked();

      expect(mockInvoke).toHaveBeenCalledTimes(1);
      expect(mockInvoke).toHaveBeenCalledWith('is_service_unlocked');
    });

    it('passes non-locked errors through without opening the gate', async () => {
      mockInvoke.mockResolvedValueOnce({
        success: false,
        data: null,
        error: 'nope',
        error_code: 'NOT_FOUND',
      });

      const res = await personaAPI.getSshKeys();

      expect(mockInvoke).toHaveBeenCalledTimes(1);
      expect(res).toEqual({
        success: false,
        data: null,
        error: 'nope',
        error_code: 'NOT_FOUND',
      });
    });
  });
});
