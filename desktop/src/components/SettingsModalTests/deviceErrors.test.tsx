import { setupMocks, mockSyncStatus, mockSyncJoin, mockSyncLeave, mockSyncList, mockSyncSetRemark, mockSyncAuthorize, mockSyncRevoke, mockIdentityHook, joinedStatus, twoDevices } from './shared';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import toast from 'react-hot-toast';

describe('SettingsModal deviceErrors', () => {
  setupMocks();

  it('surfaces the corrupted warning and keeps the join form for re-join', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue({
      success: true,
      data: { joined: false, corrupted: true, device_id: null, device_name: null },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await waitFor(() => {
      expect(screen.getByTestId('sync-devices-corrupted')).toBeInTheDocument();
    });
    // A corrupted state can still re-join (the leave-clears-residue-then-join path)
    expect(screen.getByTestId('sync-join-button')).toBeInTheDocument();
  });

  it('leaves sync after confirm and falls back to the join form', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);
    mockSyncLeave.mockResolvedValue({ success: true, data: true });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-leave-button')).toBeInTheDocument();
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-leave-button'));
    });

    await waitFor(() => {
      expect(mockSyncLeave).toHaveBeenCalled();
    });
    expect(toast.success).toHaveBeenCalledWith('已离开同步');
    // The state switches back to the join form
    await waitFor(() => {
      expect(screen.getByTestId('sync-join-button')).toBeInTheDocument();
    });
    confirmSpy.mockRestore();
  });

  it('reports join failures and keeps the form for retry', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue({
      success: true,
      data: { joined: false, corrupted: false, device_id: null, device_name: null },
    });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-join-button')).toBeInTheDocument();
    });
    fireEvent.change(screen.getByTestId('sync-device-name-input'), {
      target: { value: 'laptop' },
    });

    // Failure response
    mockSyncJoin.mockResolvedValueOnce({ success: false, error: 'denied' });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-join-button'));
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('data-scope-confirm'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('denied');
    });
    expect(screen.getByTestId('sync-join-button')).toBeInTheDocument();

    // IPC exception
    mockSyncJoin.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-join-button'));
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('data-scope-confirm'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
  });

  it('reports leave failures and keeps the joined state', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-leave-button')).toBeInTheDocument();
    });

    mockSyncLeave.mockResolvedValueOnce({ success: false, error: 'locked' });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-leave-button'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('locked');
    });
    // Still in the joined state (does not wrongly clear the device list)
    expect(screen.getByTestId('sync-leave-button')).toBeInTheDocument();

    mockSyncLeave.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-leave-button'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
    confirmSpy.mockRestore();
  });

  it('reports authorize failures without dropping the pending device', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-authorize-dev-phone')).toBeInTheDocument();
    });

    mockSyncAuthorize.mockResolvedValueOnce({ success: false, error: 'not allowed' });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-authorize-dev-phone'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('not allowed');
    });
    // The device is still on the awaiting-authorization list (not lost to a refresh)
    expect(screen.getByTestId('sync-authorize-dev-phone')).toBeInTheDocument();

    // IPC exception branch (439)
    mockSyncAuthorize.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-authorize-dev-phone'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
  });

  it('reports revoke failures and keeps the device row', async () => {
    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-revoke-dev-phone')).toBeInTheDocument();
    });

    mockSyncRevoke.mockResolvedValueOnce({ success: false, error: 'still primary' });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-revoke-dev-phone'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('still primary');
    });
    expect(screen.getByTestId('sync-revoke-dev-phone')).toBeInTheDocument();

    // IPC exception branch (458)
    mockSyncRevoke.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-revoke-dev-phone'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
    confirmSpy.mockRestore();
  });

  it('abandons a remark edit through the cancel button and reports save rejection', async () => {
    mockIdentityHook();
    mockSyncStatus.mockResolvedValue(joinedStatus);
    mockSyncList.mockResolvedValue(twoDevices);

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-remark-edit')).toBeInTheDocument();
    });

    // The cancel button exits the edit state (640) and does not hit the backend
    fireEvent.click(screen.getByTestId('sync-remark-edit'));
    expect(screen.getByTestId('sync-remark-input')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('sync-remark-cancel'));
    expect(screen.queryByTestId('sync-remark-input')).not.toBeInTheDocument();
    expect(mockSyncSetRemark).not.toHaveBeenCalled();

    // The save is rejected by IPC: the catch branch toasts (478 catch arm)
    fireEvent.click(screen.getByTestId('sync-remark-edit'));
    fireEvent.change(screen.getByTestId('sync-remark-input'), {
      target: { value: '新备注' },
    });
    mockSyncSetRemark.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-remark-save'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
  });
});
