import { setupMocks, mockInvoke } from './shared';
import { personaAPI } from '../api';

describe('api security', () => {
  setupMocks();

  it('startSshAgent passes optional master_password', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: { running: true } });

    await personaAPI.startSshAgent();
    expect(mockInvoke).toHaveBeenCalledWith('start_ssh_agent', { request: { master_password: undefined } });

    await personaAPI.startSshAgent('pw');
    expect(mockInvoke).toHaveBeenCalledWith('start_ssh_agent', { request: { master_password: 'pw' } });
  });

  it('ssh agent methods', async () => {
    await personaAPI.getSshAgentStatus();
    expect(mockInvoke).toHaveBeenCalledWith('get_ssh_agent_status');

    await personaAPI.stopSshAgent();
    expect(mockInvoke).toHaveBeenCalledWith('stop_ssh_agent');

    await personaAPI.getSshKeys();
    expect(mockInvoke).toHaveBeenCalledWith('get_ssh_keys');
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
