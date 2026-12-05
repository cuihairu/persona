import { setupMocks, mockInvoke } from './shared';
import { personaAPI } from '../api';

describe('api service', () => {
  setupMocks();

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

  it('propagates invoke rejections to callers', async () => {
    mockInvoke.mockReset();
    mockInvoke.mockRejectedValue(new Error('bridge down'));

    await expect(personaAPI.lockService()).rejects.toThrow('bridge down');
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
});
