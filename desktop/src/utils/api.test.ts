import { personaAPI } from './api';

const mockInvoke = jest.fn();
jest.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: any[]) => mockInvoke(...args),
}));

describe('utils/api PersonaAPI', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  it('walletList calls wallet_list with and without identity_id', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: { wallets: [] } });

    await personaAPI.walletList();
    expect(mockInvoke).toHaveBeenCalledWith('wallet_list');

    await personaAPI.walletList('id-1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_list', { identity_id: 'id-1' });
  });

  it('startSshAgent passes optional master_password', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: { running: true } });

    await personaAPI.startSshAgent();
    expect(mockInvoke).toHaveBeenCalledWith('start_ssh_agent', { request: { master_password: undefined } });

    await personaAPI.startSshAgent('pw');
    expect(mockInvoke).toHaveBeenCalledWith('start_ssh_agent', { request: { master_password: 'pw' } });
  });

  it('deleteIdentity uses identity_id argument', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: true });

    await personaAPI.deleteIdentity('abc');
    expect(mockInvoke).toHaveBeenCalledWith('delete_identity', { identity_id: 'abc' });
  });

  it('backup export/restore wrap path+passphrase in request envelope', async () => {
    mockInvoke.mockResolvedValue({
      success: true,
      data: { path: '/tmp/b.enc', size_bytes: 1, sha256: 'ab', exported_at: 't' },
    });
    await personaAPI.backupExportToFile('/tmp/b.enc', 'pw');
    expect(mockInvoke).toHaveBeenCalledWith('backup_export_to_file', {
      request: { path: '/tmp/b.enc', passphrase: 'pw' },
    });

    mockInvoke.mockResolvedValue({ success: true, data: { backup_copy: '/v/db.bak' } });
    await personaAPI.backupRestoreFromFile('/tmp/b.enc', 'pw');
    expect(mockInvoke).toHaveBeenCalledWith('backup_restore_from_file', {
      request: { path: '/tmp/b.enc', passphrase: 'pw' },
    });
  });

  it('server backup commands wrap args in request envelopes (S5-d)', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.backupPushToServer('pw');
    expect(mockInvoke).toHaveBeenCalledWith('backup_push_to_server', {
      request: { passphrase: 'pw' },
    });

    await personaAPI.backupListServerVersions();
    expect(mockInvoke).toHaveBeenCalledWith('backup_list_server_versions', {
      request: { limit: null },
    });

    await personaAPI.backupListServerVersions(50);
    expect(mockInvoke).toHaveBeenCalledWith('backup_list_server_versions', {
      request: { limit: 50 },
    });

    await personaAPI.backupRestoreFromServer('bk-1', 'pw');
    expect(mockInvoke).toHaveBeenCalledWith('backup_restore_from_server', {
      request: { backup_id: 'bk-1', passphrase: 'pw' },
    });

    await personaAPI.backupDeleteServerVersion('bk-1');
    expect(mockInvoke).toHaveBeenCalledWith('backup_delete_server_version', {
      request: { backup_id: 'bk-1' },
    });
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

  it('workspace settings methods map flags to flat snake_case args', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.getWorkspaceSettings();
    expect(mockInvoke).toHaveBeenCalledWith('get_workspace_settings');

    await personaAPI.setFeatureFlags({
      ssh_agent: true,
      wallet: false,
      passkeys: true,
      fetch_favicons: false,
    });
    expect(mockInvoke).toHaveBeenCalledWith('set_feature_flags', {
      ssh_agent: true,
      wallet: false,
      passkeys: true,
      fetch_favicons: false,
    });
  });

  it('walletImport forwards wif import payloads unchanged', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: { id: 'wallet-1' } });

    await personaAPI.walletImport('id-1', {
      name: 'BTC WIF',
      network: 'Bitcoin',
      import_type: 'wif',
      data: 'L4xVnV1x...',
      password: 'password123',
    });

    expect(mockInvoke).toHaveBeenCalledWith('wallet_import', {
      identity_id: 'id-1',
      request: {
        name: 'BTC WIF',
        network: 'Bitcoin',
        import_type: 'wif',
        data: 'L4xVnV1x...',
        password: 'password123',
      },
    });
  });

  it('walletExport forwards wif export payloads unchanged', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: 'L4xVnV1x...' });

    await personaAPI.walletExport({
      wallet_id: 'wallet-1',
      format: 'wif',
      include_private: false,
      password: 'password123',
    });

    expect(mockInvoke).toHaveBeenCalledWith('wallet_export', {
      request: {
        wallet_id: 'wallet-1',
        format: 'wif',
        include_private: false,
        password: 'password123',
      },
    });
  });
});

// ---------------------------------------------------------------------------
// Command mapping coverage for the remaining commands: each personaAPI method
// corresponds to one tauri invoke and its argument naming (the camelCase →
// snake_case mapping is the only logic here).
// ---------------------------------------------------------------------------

describe('utils/api command mapping coverage', () => {
  beforeEach(() => {
    mockInvoke.mockReset();
    mockInvoke.mockResolvedValue({ success: true, data: null });
  });

  it('service lifecycle methods', async () => {
    await personaAPI.initService({ master_password: 'pw', db_path: '/tmp/x.db' });
    expect(mockInvoke).toHaveBeenCalledWith('init_service', {
      request: { master_password: 'pw', db_path: '/tmp/x.db' },
    });

    await personaAPI.lockService();
    expect(mockInvoke).toHaveBeenCalledWith('lock_service');

    await personaAPI.isServiceUnlocked();
    expect(mockInvoke).toHaveBeenCalledWith('is_service_unlocked');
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

  it('ssh agent methods', async () => {
    await personaAPI.getSshAgentStatus();
    expect(mockInvoke).toHaveBeenCalledWith('get_ssh_agent_status');

    await personaAPI.stopSshAgent();
    expect(mockInvoke).toHaveBeenCalledWith('stop_ssh_agent');

    await personaAPI.getSshKeys();
    expect(mockInvoke).toHaveBeenCalledWith('get_ssh_keys');
  });

  it('wallet address and lifecycle methods', async () => {
    await personaAPI.walletListAddresses('w1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_list_addresses', { wallet_id: 'w1' });

    await personaAPI.walletGenerate('i1', { name: 'g', network: 'Ethereum', wallet_type: 'hd' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_generate', {
      identity_id: 'i1',
      request: { name: 'g', network: 'Ethereum', wallet_type: 'hd' },
    });

    await personaAPI.walletAddAddress('w1', 'wallet-pass');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_add_address', { wallet_id: 'w1', password: 'wallet-pass' });

    await personaAPI.walletDelete('w1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_delete', { wallet_id: 'w1' });

    await personaAPI.walletExport({ wallet_id: 'w1', format: 'json', include_private: false } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_export', {
      request: { wallet_id: 'w1', format: 'json', include_private: false },
    });
  });

  it('auto-lock methods', async () => {
    await personaAPI.configureAutoLock({ inactivity_timeout_secs: 300 } as any);
    expect(mockInvoke).toHaveBeenCalledWith('configure_auto_lock', {
      request: { inactivity_timeout_secs: 300 },
    });

    await personaAPI.getAutoLockStatus();
    expect(mockInvoke).toHaveBeenCalledWith('get_auto_lock_status');

    await personaAPI.touchActivity();
    expect(mockInvoke).toHaveBeenCalledWith('touch_activity');

    await personaAPI.startAutoLockMonitoring();
    expect(mockInvoke).toHaveBeenCalledWith('start_auto_lock_monitoring');

    await personaAPI.stopAutoLockMonitoring();
    expect(mockInvoke).toHaveBeenCalledWith('stop_auto_lock_monitoring');
  });

  it('audit methods', async () => {
    await personaAPI.auditQuery({ limit: 10 } as any);
    expect(mockInvoke).toHaveBeenCalledWith('audit_query', { request: { limit: 10 } });

    await personaAPI.auditStatistics();
    expect(mockInvoke).toHaveBeenCalledWith('audit_statistics');

    await personaAPI.auditCleanup(30);
    expect(mockInvoke).toHaveBeenCalledWith('audit_cleanup', { retain_days: 30 });
  });

  it('health scan defaults empty request when omitted', async () => {
    await personaAPI.healthScan();
    expect(mockInvoke).toHaveBeenCalledWith('health_scan', { request: {} });

    await personaAPI.healthScan({ min_password_score: 2 });
    expect(mockInvoke).toHaveBeenCalledWith('health_scan', {
      request: { min_password_score: 2 },
    });
  });

  it('passkey methods', async () => {
    await personaAPI.passkeyList('i1');
    expect(mockInvoke).toHaveBeenCalledWith('passkey_list', { identity_id: 'i1' });

    await personaAPI.passkeyListByRp('example.com');
    expect(mockInvoke).toHaveBeenCalledWith('passkey_list_by_rp', { rp_id: 'example.com' });

    await personaAPI.passkeyGet('p1');
    expect(mockInvoke).toHaveBeenCalledWith('passkey_get', { id: 'p1' });

    await personaAPI.passkeyDelete('p1');
    expect(mockInvoke).toHaveBeenCalledWith('passkey_delete', { id: 'p1' });

    await personaAPI.passkeyCreate({ identity_id: 'i1' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('passkey_create', {
      request: { identity_id: 'i1' },
    });

    await personaAPI.passkeySelfTest('p1');
    expect(mockInvoke).toHaveBeenCalledWith('passkey_self_test', { id: 'p1' });

    await personaAPI.passkeyExportPrivateKey('p1');
    expect(mockInvoke).toHaveBeenCalledWith('passkey_export_private_key', { id: 'p1' });
  });

  it('export / reveal / reauth methods', async () => {
    await personaAPI.exportIdentity('i1');
    expect(mockInvoke).toHaveBeenCalledWith('export_identity', { identity_id: 'i1' });

    await personaAPI.revealCredentialSecret('c1', 'password');
    expect(mockInvoke).toHaveBeenCalledWith('reveal_credential_secret', {
      request: { credential_id: 'c1', field: 'password', item_password: null },
    });

    await personaAPI.revealCredentialSecret('c1', 'wallet_mnemonic', 'item-pass');
    expect(mockInvoke).toHaveBeenLastCalledWith('reveal_credential_secret', {
      request: { credential_id: 'c1', field: 'wallet_mnemonic', item_password: 'item-pass' },
    });

    await personaAPI.reauthVerify('pw');
    expect(mockInvoke).toHaveBeenCalledWith('reauth_verify', {
      request: { master_password: 'pw', action: null },
    });
    await personaAPI.reauthVerify('pw', 'copy');
    expect(mockInvoke).toHaveBeenCalledWith('reauth_verify', {
      request: { master_password: 'pw', action: 'copy' },
    });
  });

  it('biometric methods map with dbPath/null arg shapes', async () => {
    // status: top-level dbPath argument (the command signature takes a bare argument, not a request wrapper)
    await personaAPI.biometricStatus();
    expect(mockInvoke).toHaveBeenCalledWith('biometric_status', { dbPath: null });

    await personaAPI.biometricStatus('/tmp/x.db');
    expect(mockInvoke).toHaveBeenCalledWith('biometric_status', { dbPath: '/tmp/x.db' });

    // enable: the password exists only inside the request body
    await personaAPI.biometricEnable('pw');
    expect(mockInvoke).toHaveBeenCalledWith('biometric_enable', {
      request: { master_password: 'pw' },
    });

    // disable: idempotent delete, no arguments
    await personaAPI.biometricDisable();
    expect(mockInvoke).toHaveBeenCalledWith('biometric_disable');

    // unlock: db_path goes inside the request body (same shape as init_service)
    await personaAPI.biometricUnlock();
    expect(mockInvoke).toHaveBeenCalledWith('biometric_unlock', {
      request: { db_path: null },
    });

    await personaAPI.biometricUnlock('/tmp/x.db');
    expect(mockInvoke).toHaveBeenCalledWith('biometric_unlock', {
      request: { db_path: '/tmp/x.db' },
    });
  });

  it('wallet transaction and approval methods', async () => {
    await personaAPI.walletCreateTransaction({ wallet_id: 'w1' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_create_transaction', {
      request: { wallet_id: 'w1' },
    });

    await personaAPI.walletPendingTransactions('w1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_pending_transactions', { wallet_id: 'w1' });

    await personaAPI.walletSignTransaction({ transaction_id: 't1' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_sign_transaction', {
      request: { transaction_id: 't1' },
    });

    await personaAPI.sshApprovalRespond('r1', true);
    expect(mockInvoke).toHaveBeenCalledWith('ssh_approval_respond', {
      request: { request_id: 'r1', allow: true },
    });

    await personaAPI.passkeyApprovalRespond('r1', false);
    expect(mockInvoke).toHaveBeenCalledWith('passkey_approval_respond', {
      request: { request_id: 'r1', allow: false },
    });
  });

  it('propagates invoke rejections to callers', async () => {
    mockInvoke.mockReset();
    mockInvoke.mockRejectedValue(new Error('bridge down'));

    await expect(personaAPI.lockService()).rejects.toThrow('bridge down');
  });

  it('E2EE sync device and conflict methods map to tauri invokes', async () => {
    // Device management (3b): status/join/leave/list take no arguments or a single word argument
    await personaAPI.syncDeviceStatus();
    expect(mockInvoke).toHaveBeenCalledWith('sync_device_status');

    await personaAPI.syncJoin('laptop');
    expect(mockInvoke).toHaveBeenCalledWith('sync_join', { deviceName: 'laptop' });

    await personaAPI.syncLeave();
    expect(mockInvoke).toHaveBeenCalledWith('sync_leave');

    await personaAPI.syncListDevices();
    expect(mockInvoke).toHaveBeenCalledWith('sync_list_devices');

    await personaAPI.syncAuthorize('d-2');
    expect(mockInvoke).toHaveBeenCalledWith('sync_authorize', { targetDeviceId: 'd-2' });

    await personaAPI.syncRevoke('d-2');
    expect(mockInvoke).toHaveBeenCalledWith('sync_revoke', { targetDeviceId: 'd-2' });

    // Sync cycle and conflict resolution (3c): sync_now takes no arguments, resolution carries itemId + adoptOpId
    await personaAPI.syncNow();
    expect(mockInvoke).toHaveBeenCalledWith('sync_now');

    // Group key rotation (3d): no arguments
    await personaAPI.syncRotate();
    expect(mockInvoke).toHaveBeenCalledWith('sync_rotate');

    await personaAPI.syncConflictsList();
    expect(mockInvoke).toHaveBeenCalledWith('sync_conflicts_list');

    await personaAPI.syncConflictResolve('item-1', 'op-9');
    expect(mockInvoke).toHaveBeenCalledWith('sync_conflict_resolve', {
      itemId: 'item-1',
      adoptOpId: 'op-9',
    });
  });

  // Tauri 2 rejects the invoke promise with a string; the api layer must
  // normalize it into an Error, otherwise a caller's
  // `err instanceof Error ? err.message : generic message` only shows
  // "save failed" and the underlying cause (e.g. missing required key) is
  // swallowed.
  it('normalizes string rejections into Error instances carrying the cause', async () => {
    mockInvoke.mockRejectedValueOnce(
      "invalid args 'sshAgent' for command 'set_feature_flags': missing required key sshAgent",
    );
    await expect(
      personaAPI.setFeatureFlags({
        ssh_agent: true,
        wallet: true,
        passkeys: true,
        fetch_favicons: true,
      }),
    ).rejects.toThrow(
      "invalid args 'sshAgent' for command 'set_feature_flags': missing required key sshAgent",
    );

    mockInvoke.mockRejectedValueOnce('');
    await expect(personaAPI.lockService()).rejects.toThrow('""');

    mockInvoke.mockRejectedValueOnce({ code: 7 });
    await expect(personaAPI.lockService()).rejects.toThrow('{"code":7}');
  });

  // A rejection that is already an Error passes through untouched (no double wrapping that loses the stack)
  it('passes Error rejections through untouched', async () => {
    const boom = new Error('backend exploded');
    mockInvoke.mockRejectedValueOnce(boom);
    await expect(personaAPI.lockService()).rejects.toBe(boom);
  });

  // Thin pass-through wrapper surface: settings narrow writes / travel mode / Connect / sync
  it('settings, travel, connect and sync methods map to tauri invokes', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.setPasswordExpiry(90);
    expect(mockInvoke).toHaveBeenLastCalledWith('set_password_expiry', { days: 90 });

    await personaAPI.setLocale('zh-CN');
    expect(mockInvoke).toHaveBeenLastCalledWith('set_locale', { locale: 'zh-CN' });

    await personaAPI.changeMasterPassword('old', 'new');
    expect(mockInvoke).toHaveBeenLastCalledWith('change_master_password', {
      request: { old_password: 'old', new_password: 'new', db_path: null },
    });
    await personaAPI.changeMasterPassword('old', 'new', '/tmp/x.db');
    expect(mockInvoke).toHaveBeenLastCalledWith('change_master_password', {
      request: { old_password: 'old', new_password: 'new', db_path: '/tmp/x.db' },
    });

    await personaAPI.getTravelStatus();
    expect(mockInvoke).toHaveBeenLastCalledWith('get_travel_status');

    await personaAPI.setTravelMarked('id-1', true);
    expect(mockInvoke).toHaveBeenLastCalledWith('set_travel_marked', { identityId: 'id-1', marked: true });

    await personaAPI.enterTravelMode('pass');
    expect(mockInvoke).toHaveBeenLastCalledWith('enter_travel_mode', { passphrase: 'pass' });

    await personaAPI.exitTravelMode('pass');
    expect(mockInvoke).toHaveBeenLastCalledWith('exit_travel_mode', { passphrase: 'pass' });

    await personaAPI.connectServerStart();
    expect(mockInvoke).toHaveBeenLastCalledWith('connect_server_start', { port: null });
    await personaAPI.connectServerStart(8080);
    expect(mockInvoke).toHaveBeenLastCalledWith('connect_server_start', { port: 8080 });

    await personaAPI.connectServerStop();
    expect(mockInvoke).toHaveBeenLastCalledWith('connect_server_stop');

    await personaAPI.connectServerStatus();
    expect(mockInvoke).toHaveBeenLastCalledWith('connect_server_status');

    await personaAPI.connectTokenCreate('label', { identities: [], item_types: ['password'], verbs: ['read'] });
    expect(mockInvoke).toHaveBeenLastCalledWith('connect_token_create', {
      label: 'label',
      scope: { identities: [], item_types: ['password'], verbs: ['read'] },
    });

    await personaAPI.connectTokenList();
    expect(mockInvoke).toHaveBeenLastCalledWith('connect_token_list');

    await personaAPI.connectTokenRevoke('t-1');
    expect(mockInvoke).toHaveBeenLastCalledWith('connect_token_revoke', { id: 't-1' });

    await personaAPI.setSyncConfig({ enabled: true, server_url: 'https://s', server_token: '' } as never);
    expect(mockInvoke).toHaveBeenLastCalledWith('set_sync_config', {
      enabled: true,
      server_url: 'https://s',
      server_token: '',
    });

    await personaAPI.syncTokenPresent();
    expect(mockInvoke).toHaveBeenLastCalledWith('sync_token_present');

    await personaAPI.syncDeviceStatus();
    expect(mockInvoke).toHaveBeenLastCalledWith('sync_device_status');

    await personaAPI.syncJoin('device');
    expect(mockInvoke).toHaveBeenLastCalledWith('sync_join', { deviceName: 'device' });

    await personaAPI.syncLeave();
    expect(mockInvoke).toHaveBeenLastCalledWith('sync_leave');
  });

  it('credential update methods wrap requests', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.updateCredential({ id: 'c-1' } as never);
    expect(mockInvoke).toHaveBeenLastCalledWith('update_credential', { request: { id: 'c-1' } });

    await personaAPI.updateCredentialData({ id: 'c-1' } as never);
    expect(mockInvoke).toHaveBeenLastCalledWith('update_credential_data', { request: { id: 'c-1' } });
  });

  it('ssh key file methods map to tauri invokes', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.inspectSshKeyFile('/home/x/id_ed25519');
    expect(mockInvoke).toHaveBeenLastCalledWith('inspect_ssh_key_file', { path: '/home/x/id_ed25519' });

    await personaAPI.importSshKey({ identity_id: 'i-1', path: '/home/x/id_ed25519', name: 'n', passphrase: 'p' });
    expect(mockInvoke).toHaveBeenLastCalledWith('import_ssh_key', {
      request: { identity_id: 'i-1', path: '/home/x/id_ed25519', name: 'n', passphrase: 'p' },
    });

    await personaAPI.generateSshKey({ identity_id: 'i-1', key_type: 'ed25519', comment: 'c', name: 'n' });
    expect(mockInvoke).toHaveBeenLastCalledWith('generate_ssh_key', {
      request: { identity_id: 'i-1', key_type: 'ed25519', comment: 'c', name: 'n' },
    });
  });

  it('quick access and focus methods map to tauri invokes', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: null });

    await personaAPI.quickAccessStatus();
    expect(mockInvoke).toHaveBeenLastCalledWith('quick_access_status');

    await personaAPI.quickAccessSet(true, null);
    expect(mockInvoke).toHaveBeenLastCalledWith('quick_access_set', { enabled: true, accelerator: null });

    await personaAPI.quickAccessOpen();
    expect(mockInvoke).toHaveBeenLastCalledWith('quick_access_open');

    await personaAPI.quickAccessOpenCredential('i-1', 'c-1');
    expect(mockInvoke).toHaveBeenLastCalledWith('quick_access_open_credential', {
      request: { identity_id: 'i-1', credential_id: 'c-1' },
    });

    await personaAPI.focusMainWindow();
    expect(mockInvoke).toHaveBeenLastCalledWith('focus_main_window');
  });

  it('wallet mnemonic and item-password methods map to tauri invokes', async () => {
    await personaAPI.walletValidateMnemonic('abandon ability');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_validate_mnemonic', { phrase: 'abandon ability' });

    await personaAPI.walletGenerateMnemonic(24);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_generate_mnemonic', { word_count: 24 });

    await personaAPI.walletSetItemPassword('c1', 'pw', 'hint');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_set_item_password', {
      credential_id: 'c1',
      password: 'pw',
      hint: 'hint',
    });

    await personaAPI.walletClearItemPassword('c1', 'pw');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_clear_item_password', {
      credential_id: 'c1',
      item_password: 'pw',
    });
  });

  it('account methods map to tauri invokes (M2 scaffold)', async () => {
    const acct = 'acct-1';

    await personaAPI.accountRegister({ username: 'u' });
    expect(mockInvoke).toHaveBeenCalledWith('account_register', {
      request: { username: 'u' },
    });

    await personaAPI.accountPasskeyCreateOptions(acct, {
      rp_id: 'example.com',
      user_handle: 'uh',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_passkey_create_options', {
      account_id: acct,
      request: { rp_id: 'example.com', user_handle: 'uh' },
    });

    await personaAPI.accountPasskeyRegister(acct, {
      attestation_response: { credentialId: 'cid', attestationObject: 'YXR0' },
      client_data_json: 'cdj',
      origin: 'https://example.com',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_passkey_register', {
      account_id: acct,
      request: {
        attestation_response: { credentialId: 'cid', attestationObject: 'YXR0' },
        client_data_json: 'cdj',
        origin: 'https://example.com',
      },
    });

    // First step of the login ceremony: exchange the credential id for a server challenge
    await personaAPI.accountPasskeyLoginOptions(acct, { credential_id: 'cid' });
    expect(mockInvoke).toHaveBeenCalledWith('account_passkey_login_options', {
      account_id: acct,
      request: { credential_id: 'cid' },
    });

    await personaAPI.accountSrpRegister(acct, { device_name: 'laptop', salt: 'c2FsdA', verifier: 'dmVy' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_register', {
      account_id: acct,
      request: { device_name: 'laptop', salt: 'c2FsdA', verifier: 'dmVy' },
    });

    await personaAPI.accountSrpChallenge(acct, { device_name: 'laptop', client_public: 'cHVi' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_challenge', {
      account_id: acct,
      request: { device_name: 'laptop', client_public: 'cHVi' },
    });

    await personaAPI.accountSrpVerify(acct, { session_id: 's1', client_proof: 'cHJvb2Y' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_verify', {
      account_id: acct,
      request: { session_id: 's1', client_proof: 'cHJvb2Y' },
    });

    // Wizard style: the passphrase goes in, no wire values come out (the salt/verifier/M1 derivation all happens in core)
    await personaAPI.accountSrpRegisterWithPassword(acct, {
      device_name: 'laptop',
      password: 'pw',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_register_with_password', {
      account_id: acct,
      request: { device_name: 'laptop', password: 'pw' },
    });

    await personaAPI.accountSrpLogin(acct, { device_name: 'laptop', password: 'pw' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_login', {
      account_id: acct,
      request: { device_name: 'laptop', password: 'pw' },
    });

    await personaAPI.accountExchangeSession(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_exchange_session', {
      account_id: acct,
    });

    await personaAPI.accountSignOut(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_sign_out', {
      account_id: acct,
    });

    await personaAPI.accountSetBinding({
      account_id: acct,
      username: acct,
      device_name: 'laptop',
    });
    expect(mockInvoke).toHaveBeenCalledWith('set_account_binding', {
      binding: { account_id: acct, username: acct, device_name: 'laptop' },
    });

    await personaAPI.accountSetBinding(null);
    expect(mockInvoke).toHaveBeenCalledWith('set_account_binding', {
      binding: null,
    });

    await personaAPI.accountGenerateRecoveryCodes(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_generate_recovery_codes', {
      account_id: acct,
    });

    await personaAPI.accountVerifyRecoveryCode(acct, { code: 'XXXX-XXXX' });
    expect(mockInvoke).toHaveBeenCalledWith('account_verify_recovery_code', {
      account_id: acct,
      request: { code: 'XXXX-XXXX' },
    });

    await personaAPI.accountAuthorizeDevice(acct, {
      device_id: 'd1',
      public_key: 'cHVi',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_authorize_device', {
      account_id: acct,
      request: { device_id: 'd1', public_key: 'cHVi' },
    });

    await personaAPI.accountListDevices(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_list_devices', {
      account_id: acct,
    });

    await personaAPI.accountRevokeDevice(acct, 'd1');
    expect(mockInvoke).toHaveBeenCalledWith('account_revoke_device', {
      account_id: acct,
      device_id: 'd1',
    });

    // The two shapes of session evidence: the SRP 15-minute token / a passkey assertion (exactly one)
    await personaAPI.accountCreateSession(acct, { srp_token: 'tok15m' });
    expect(mockInvoke).toHaveBeenCalledWith('account_create_session', {
      account_id: acct,
      request: { srp_token: 'tok15m' },
    });

    await personaAPI.accountCreateSession(acct, {
      passkey_assertion: {
        credential_id: 'cid',
        client_data_json: 'cdj',
        origin: 'https://example.com',
        authenticator_data: 'YXV0aERhdGE',
        signature: 'c2ln',
      },
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_create_session', {
      account_id: acct,
      request: {
        passkey_assertion: {
          credential_id: 'cid',
          client_data_json: 'cdj',
          origin: 'https://example.com',
          authenticator_data: 'YXV0aERhdGE',
          signature: 'c2ln',
        },
      },
    });

    await personaAPI.accountRevokeSession(acct, 'tok24h');
    expect(mockInvoke).toHaveBeenCalledWith('account_revoke_session', {
      account_id: acct,
      session_token: 'tok24h',
    });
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

  it('tray locale and device remark pass through to the backend', async () => {
    await personaAPI.setTrayLocale({ tray: { show: true } } as any);
    expect(mockInvoke).toHaveBeenCalledWith('set_tray_locale', {
      labels: { tray: { show: true } },
    });

    await personaAPI.syncSetDeviceRemark('  my device  ');
    expect(mockInvoke).toHaveBeenCalledWith('sync_set_device_remark', {
      remark: '  my device  ',
    });
  });

  it('sync status and group lifecycle methods map to their invokes', async () => {
    await personaAPI.syncStatus();
    expect(mockInvoke).toHaveBeenCalledWith('sync_status');

    await personaAPI.syncGroupStatus();
    expect(mockInvoke).toHaveBeenCalledWith('sync_group_status');

    await personaAPI.syncGroupPairingCreate();
    expect(mockInvoke).toHaveBeenCalledWith('sync_group_pairing_create');

    await personaAPI.syncGroupPairingPoll('sess-1');
    expect(mockInvoke).toHaveBeenCalledWith('sync_group_pairing_poll', {
      sessionId: 'sess-1',
    });

    await personaAPI.syncGroupPairingCancel('sess-1');
    expect(mockInvoke).toHaveBeenCalledWith('sync_group_pairing_cancel', {
      sessionId: 'sess-1',
    });

    await personaAPI.syncGroupJoinBegin('persona://join/abc');
    expect(mockInvoke).toHaveBeenCalledWith('sync_group_join_begin', {
      inviteLink: 'persona://join/abc',
    });

    await personaAPI.syncGroupJoinConfirm('sess-1');
    expect(mockInvoke).toHaveBeenCalledWith('sync_group_join_confirm', {
      sessionId: 'sess-1',
    });

    await personaAPI.syncGroupJoinCancel('sess-1');
    expect(mockInvoke).toHaveBeenCalledWith('sync_group_join_cancel', {
      sessionId: 'sess-1',
    });
  });

  it('custom fields and ssh integration map to their invokes', async () => {
    await personaAPI.getCredentialCustomFields('c1');
    expect(mockInvoke).toHaveBeenCalledWith('get_credential_custom_fields', {
      credential_id: 'c1',
    });

    await personaAPI.setCredentialCustomFields('c1', [
      { id: 'f1', label: 'k', value: 'v', type: 'text', section: null },
    ]);
    expect(mockInvoke).toHaveBeenCalledWith('set_credential_custom_fields', {
      credential_id: 'c1',
      fields: [{ id: 'f1', label: 'k', value: 'v', type: 'text', section: null }],
    });

    await personaAPI.sshAgentIntegrationStatus();
    expect(mockInvoke).toHaveBeenCalledWith('ssh_agent_integration_status');

    await personaAPI.sshAgentIntegrationEnable();
    expect(mockInvoke).toHaveBeenCalledWith('ssh_agent_integration_enable');

    await personaAPI.sshAgentIntegrationDisable();
    expect(mockInvoke).toHaveBeenCalledWith('ssh_agent_integration_disable');

    await personaAPI.sshAgentConfigAnalysis();
    expect(mockInvoke).toHaveBeenCalledWith('ssh_agent_config_analysis');
  });

  it('fill target and generator hotkey methods map to their invokes', async () => {
    await personaAPI.fillTargetStatus();
    expect(mockInvoke).toHaveBeenCalledWith('fill_target_status');

    await personaAPI.desktopFillCredential('c1', true, 'snap-1');
    expect(mockInvoke).toHaveBeenCalledWith('desktop_fill_credential', {
      credential_id: 'c1',
      confirmed: true,
      snapshot_id: 'snap-1',
    });

    await personaAPI.generatorStatus();
    expect(mockInvoke).toHaveBeenCalledWith('generator_status');

    await personaAPI.generatorSet(true, 'CmdOrCtrl+G');
    expect(mockInvoke).toHaveBeenCalledWith('generator_set', {
      enabled: true,
      accelerator: 'CmdOrCtrl+G',
    });

    await personaAPI.generatorOpen();
    expect(mockInvoke).toHaveBeenCalledWith('generator_open');
  });
});
