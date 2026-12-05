import { setupMocks, mockInvoke } from './shared';
import { personaAPI } from '../api';

describe('api syncBackup', () => {
  setupMocks();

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
});
