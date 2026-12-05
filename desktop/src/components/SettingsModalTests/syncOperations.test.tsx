import { setupMocks, mockSyncStatus, mockSyncList, mockSyncNow, mockSyncStatusReport, mockSyncRotate, mockSyncConflictsList, mockIdentityHook, joinedStatus, twoDevices, conflictedList } from './shared';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import toast from 'react-hot-toast';

describe('SettingsModal syncOperations', () => {
  setupMocks();

  it('shows the sync status row: up-to-date, behind and hidden-when-unavailable', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    // Up to date: group version + green verdict + last sync time
    mockSyncStatusReport.mockResolvedValue({
      success: true,
      data: {
        headSeq: 42,
        localWatermark: 42,
        behind: 0,
        pendingPush: 0,
        lastSyncAt: '2026-10-05T10:00:00Z',
      },
    });
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-status-row')).toBeInTheDocument();
    });
    expect(screen.getByTestId('sync-status-head')).toHaveTextContent('组版本号 #42');
    expect(screen.getByTestId('sync-status-uptodate')).toHaveTextContent('已最新');
    expect(screen.queryByTestId('sync-status-behind')).not.toBeInTheDocument();
    expect(screen.getByTestId('sync-status-last-sync')).toHaveTextContent('最近同步');

    // Five behind: the yellow bar replaces the green verdict (a fresh snapshot on remount)
    cleanup();
    mockSyncStatusReport.mockResolvedValue({
      success: true,
      data: { headSeq: 47, localWatermark: 42, behind: 5, pendingPush: 3, lastSyncAt: null },
    });
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-status-behind')).toBeInTheDocument();
    });
    expect(screen.getByTestId('sync-status-behind')).toHaveTextContent('落后 5 条指令');
    expect(screen.queryByTestId('sync-status-uptodate')).not.toBeInTheDocument();
    expect(screen.getByTestId('sync-status-last-sync')).toHaveTextContent('从未同步');
  });

  it('hides the sync status row when the snapshot query fails', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    // Server unreachable: a query failure must keep the row hidden (no lying "up to date")
    mockSyncStatusReport.mockResolvedValue({ success: false, data: null });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-devices-joined')).toBeInTheDocument();
    });
    await act(async () => {}); // flush the watermark effect's rejected promise
    expect(screen.queryByTestId('sync-status-row')).not.toBeInTheDocument();
  });

  // Rotation entry (phase 3d): after confirmation it calls sync_rotate and reports the count; cancelling never calls it.
  // The full rotation semantics are covered by the core runtime plus the real-TCP server tests.
  it('rotates the group key after confirm and reports the counts', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    mockSyncRotate.mockResolvedValue({
      success: true,
      data: { rewrapped: 2, skipped: 0, pushed: 4 },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-rotate-button')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-rotate-button'));
    });

    expect(confirmSpy).toHaveBeenCalled();
    await waitFor(() => {
      expect(mockSyncRotate).toHaveBeenCalled();
    });
    expect(toast.success).toHaveBeenCalledWith('轮换完成——重包 2 条，跳过 0 条，推送 4 条');
    confirmSpy.mockRestore();
  });

  it('skips rotation when the confirm is dismissed', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(false);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-rotate-button')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-rotate-button'));
    });

    expect(mockSyncRotate).not.toHaveBeenCalled();
    confirmSpy.mockRestore();
  });

  // Concurrent rotation mutual exclusion (epoch optimistic lock): the later arrival gets the CONCURRENT_CONFLICT code
  // and a targeted retry hint rather than a generic "rotation failed".
  it('shows a retry hint when rotation hits a concurrent conflict', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    mockSyncRotate.mockResolvedValue({
      success: false,
      error: 'Group key rotation failed: Concurrent operation conflict: ...',
      error_code: 'CONCURRENT_CONFLICT',
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-rotate-button')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-rotate-button'));
    });

    await waitFor(() => {
      expect(mockSyncRotate).toHaveBeenCalled();
    });
    expect(toast.error).toHaveBeenCalledWith(
      '另一台设备刚刚完成了组密钥轮换——你的数据未受影响，请重试轮换。',
    );
    confirmSpy.mockRestore();
  });

  it('syncs now, shows the conflict banner and auto-opens the resolution modal', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue({ success: true, data: [] });
    mockSyncNow.mockResolvedValue({
      success: true,
      data: { pulled: 2, materialized: 1, conflicts: 1, pending_identity: 0, pushed: 1, backfilled: 0 },
    });
    mockSyncConflictsList.mockResolvedValue(conflictedList);

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-now-button')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-now-button'));
    });

    await waitFor(() => {
      expect(mockSyncNow).toHaveBeenCalled();
    });
    // conflicts>0: the banner lights up and the arbitration modal opens automatically
    await waitFor(() => {
      expect(screen.getByTestId('sync-conflicts-banner')).toBeInTheDocument();
    });
    expect(screen.getByTestId('sync-conflicts-banner')).toHaveTextContent(
      '1 个条目存在并发修改的冲突版本',
    );
    await waitFor(() => {
      expect(screen.getByTestId('sync-conflicts-modal')).toBeInTheDocument();
    });
  });

  it('hides the conflict entry point when the report has no conflicts', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue({ success: true, data: [] });
    mockSyncNow.mockResolvedValue({
      success: true,
      data: { pulled: 1, materialized: 1, conflicts: 0, pending_identity: 0, pushed: 0, backfilled: 0 },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-now-button')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-now-button'));
    });

    await waitFor(() => {
      expect(toast.success).toHaveBeenCalledWith(
        '同步完成——拉取 1 条，推送 0 条',
      );
    });
    expect(screen.queryByTestId('sync-conflicts-banner')).not.toBeInTheDocument();
    expect(screen.queryByTestId('sync-conflicts-modal')).not.toBeInTheDocument();
  });

  it('shows the sync status load failure message', async () => {
    mockIdentityHook();

    // Failure-response branch (279). syncDeviceStatus is now consumed by two sections (the sync-methods section
    // also reads the derived state to display "not joined"), so a persistent mock is used instead of mockResolvedValueOnce --
    // otherwise the Once value is taken by the sync-methods section, which mounts first, and this section never sees the failure (deliverable 4
    // introduced the second consumer and the test adapted to the new fact; the assertion's intent is unchanged).
    mockSyncStatus.mockResolvedValue({ success: false, error: 'locked' });
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-devices-error')).toHaveTextContent('同步状态加载失败');
    });

    // IPC exception branch (280-281)
    cleanup();
    mockSyncStatus.mockRejectedValue(new Error('backend gone'));
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-devices-error')).toHaveTextContent('同步状态加载失败');
    });
  });

  it('reports sync-now failures and clears busy state', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue({ success: true, data: [] });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-now-button')).toBeInTheDocument();
    });

    mockSyncNow.mockResolvedValueOnce({ success: false, error: 'offline' });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-now-button'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('offline');
    });

    mockSyncNow.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-now-button'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
    // busy has reset and the button is clickable again
    expect(screen.getByTestId('sync-now-button')).toBeEnabled();
  });

  it('reports a generic rotation failure without a concurrent-conflict hint', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-rotate-button')).toBeInTheDocument();
    });

    mockSyncRotate.mockResolvedValueOnce({ success: false, error: 'boom' });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-rotate-button'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('boom');
    });

    mockSyncRotate.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-rotate-button'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
    confirmSpy.mockRestore();
  });

  it('reopens the conflict modal from the banner button and closes it via keep-current', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue({ success: true, data: [] });
    mockSyncNow.mockResolvedValue({
      success: true,
      data: { pulled: 2, materialized: 1, conflicts: 1, pending_identity: 0, pushed: 1, backfilled: 0 },
    });
    mockSyncConflictsList.mockResolvedValue(conflictedList);

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-now-button')).toBeInTheDocument();
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-now-button'));
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-conflicts-modal')).toBeInTheDocument();
    });

    // Closing the modal (747): not handled yet
    fireEvent.click(within(screen.getByTestId('sync-conflicts-modal')).getByText('暂不处理'));
    await waitFor(() => {
      expect(screen.queryByTestId('sync-conflicts-modal')).not.toBeInTheDocument();
    });

    // Reopens from the banner button (597)
    fireEvent.click(screen.getByTestId('sync-view-conflicts-button'));
    expect(screen.getByTestId('sync-conflicts-modal')).toBeInTheDocument();
  });
});
