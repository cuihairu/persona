import { setupMocks, mockSyncStatus, mockSyncJoin, mockSyncList, mockSyncSetRemark, mockSyncAuthorize, mockSyncRevoke, mockIdentityHook, joinedStatus, twoDevices } from './shared';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import toast from 'react-hot-toast';

describe('SettingsModal devices', () => {
  setupMocks();

  it('shows the join form while not joined and skips the device list', async () => {
    mockIdentityHook();
    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await waitFor(() => {
      expect(screen.getByTestId('sync-join-button')).toBeInTheDocument();
    });
    expect(screen.getByTestId('sync-device-name-input')).toBeInTheDocument();
    expect(mockSyncList).not.toHaveBeenCalled();
  });

  it('rejects an empty device name without touching the backend', async () => {
    mockIdentityHook();
    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-join-button'));
    });

    expect(mockSyncJoin).not.toHaveBeenCalled();
    expect(toast.error).toHaveBeenCalledWith('请填写设备名称');
  });

  it('joins with the trimmed name and toasts the pending hint', async () => {
    mockIdentityHook();
    mockSyncJoin.mockResolvedValue({
      success: true,
      data: { device_id: 'dev-new', device_name: '我的笔记本', pending: true },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-device-name-input')).toBeInTheDocument();
    });

    fireEvent.change(screen.getByTestId('sync-device-name-input'), {
      target: { value: '  我的笔记本  ' },
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-join-button'));
    });

    // Before joining it first raises the E2EE data-scope disclosure; only confirmation calls the backend
    expect(screen.getByTestId('data-scope-modal')).toHaveAttribute('data-scope', 'e2ee');
    expect(mockSyncJoin).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.click(screen.getByTestId('data-scope-confirm'));
    });

    await waitFor(() => {
      expect(mockSyncJoin).toHaveBeenCalledWith('我的笔记本');
    });
    expect(toast.success).toHaveBeenCalledWith('已登记——请在另一台已授权设备上授权本机');
  });

  it('renders the joined state with this-device and pending badges', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await waitFor(() => {
      expect(screen.getByTestId('sync-devices-joined')).toBeInTheDocument();
    });
    expect(screen.getByText('已加入：laptop')).toBeInTheDocument();
    // The device list is fetched asynchronously in the follow-up effect triggered by status.joined
    await waitFor(() => {
      expect(screen.getByTestId('sync-device-this-badge')).toBeInTheDocument();
    });
    expect(screen.getByTestId('sync-device-pending-badge')).toBeInTheDocument();
    expect(mockSyncList).toHaveBeenCalled();

    // The local row has no authorize/revoke buttons; the phone row awaiting authorization has an authorize button
    expect(screen.getByTestId('sync-authorize-dev-phone')).toBeInTheDocument();
    expect(screen.getByTestId('sync-revoke-dev-phone')).toBeInTheDocument();
    expect(screen.queryByTestId('sync-authorize-dev-self')).not.toBeInTheDocument();
    expect(screen.queryByTestId('sync-revoke-dev-self')).not.toBeInTheDocument();

    // The leave entry
    expect(screen.getByTestId('sync-leave-button')).toBeInTheDocument();
  });

  it('edits this-device remark inline and backfills the normalized value', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    mockSyncSetRemark.mockResolvedValue({ success: true, data: '书房的主力机' });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-remark-edit')).toBeInTheDocument();
    });

    // An empty note shows placeholder copy; other people's devices are read-only (S4: only the owner may write a note)
    expect(screen.getByText('暂无备注')).toBeInTheDocument();
    expect(screen.getByText('备用机')).toBeInTheDocument();
    expect(screen.getAllByTestId('sync-remark-edit')).toHaveLength(1);

    fireEvent.click(screen.getByTestId('sync-remark-edit'));
    const input = screen.getByTestId('sync-remark-input') as HTMLInputElement;
    expect(input.value).toBe('');
    fireEvent.change(input, { target: { value: '  书房的主力机  ' } });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-remark-save'));
    });

    expect(mockSyncSetRemark).toHaveBeenCalledWith('  书房的主力机  ');
    // The server's normalized value (post-trim) is written back inline and the edit state exits
    await waitFor(() => {
      expect(screen.getByText('书房的主力机')).toBeInTheDocument();
    });
    expect(screen.queryByTestId('sync-remark-input')).not.toBeInTheDocument();
    expect(toast.success).toHaveBeenCalledWith('备注已更新');
  });

  it('toasts on remark failure and Escape abandons the edit', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    mockSyncSetRemark.mockResolvedValue({ success: false, error: 'remark too long' });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-remark-edit')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId('sync-remark-edit'));
    fireEvent.change(screen.getByTestId('sync-remark-input'), {
      target: { value: '过长备注' },
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-remark-save'));
    });
    expect(toast.error).toHaveBeenCalledWith('remark too long');
    // A failure does not exit the edit state; fix and retry, or abandon with Escape
    expect(screen.getByTestId('sync-remark-input')).toBeInTheDocument();
    fireEvent.keyDown(screen.getByTestId('sync-remark-input'), { key: 'Escape' });
    expect(screen.queryByTestId('sync-remark-input')).not.toBeInTheDocument();
  });

  it('revokes a device after confirm and refreshes the list', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    mockSyncRevoke.mockResolvedValue({ success: true, data: true });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-revoke-dev-phone')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-revoke-dev-phone'));
    });

    expect(confirmSpy).toHaveBeenCalled();
    await waitFor(() => {
      expect(mockSyncRevoke).toHaveBeenCalledWith('dev-phone');
    });
    expect(toast.success).toHaveBeenCalledWith('设备已吊销');
    confirmSpy.mockRestore();
  });

  it('keeps the device when the revoke confirm is dismissed', async () => {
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
      expect(screen.getByTestId('sync-revoke-dev-phone')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-revoke-dev-phone'));
    });

    expect(mockSyncRevoke).not.toHaveBeenCalled();
    confirmSpy.mockRestore();
  });

  it('authorizes a pending device through the authorize button', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    mockSyncAuthorize.mockResolvedValue({ success: true, data: true });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-authorize-dev-phone')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-authorize-dev-phone'));
    });

    await waitFor(() => {
      expect(mockSyncAuthorize).toHaveBeenCalledWith('dev-phone');
    });
    expect(toast.success).toHaveBeenCalledWith('已授权「phone」');
  });
});
