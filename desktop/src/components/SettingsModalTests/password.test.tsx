import { setupMocks, mockGetSettings, mockSetExpiry, mockChangePw, mockIdentityHook } from './shared';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import { usePersonaService } from '@/hooks/usePersonaService';
import { DEFAULT_FEATURE_FLAGS } from '@/stores/appStore';
import toast from 'react-hot-toast';

describe('SettingsModal password', () => {
  setupMocks();

  // -------------------------------------------------------------------------
  // Password-security section (expiry policy + manual password change)
  // -------------------------------------------------------------------------

  it('renders the expiry selector with the persisted policy value', async () => {
    mockIdentityHook();
    mockGetSettings.mockResolvedValue({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        password_expiry_days: 90,
        sync: null,
      },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await waitFor(() => {
      expect(screen.getByTestId('password-expiry-select')).toHaveValue('90');
    });
    expect(screen.getByTestId('change-password-button')).toBeEnabled();
  });

  it('defaults the expiry selector to Never and writes a numeric policy', async () => {
    mockIdentityHook();
    mockSetExpiry.mockResolvedValueOnce({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        password_expiry_days: 180,
        sync: null,
      },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    // Defaults to Never until server truth is written back (the same shape when an older JSON omits the key)
    await waitFor(() => {
      expect(screen.getByTestId('password-expiry-select')).toHaveValue('');
    });

    fireEvent.change(screen.getByTestId('password-expiry-select'), {
      target: { value: '180' },
    });

    await waitFor(() => {
      expect(mockSetExpiry).toHaveBeenCalledWith(180);
    });
    // Fills back using the server's return value as the authority
    await waitFor(() => {
      expect(screen.getByTestId('password-expiry-select')).toHaveValue('180');
    });
    expect(toast.success).toHaveBeenCalledWith('密码策略已保存');
  });

  it('writes null when the policy is switched back to Never', async () => {
    mockIdentityHook();
    mockGetSettings.mockResolvedValue({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        password_expiry_days: 365,
        sync: null,
      },
    });
    mockSetExpiry.mockResolvedValueOnce({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        password_expiry_days: null,
        sync: null,
      },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('password-expiry-select')).toHaveValue('365');
    });

    fireEvent.change(screen.getByTestId('password-expiry-select'), { target: { value: '' } });

    await waitFor(() => {
      expect(mockSetExpiry).toHaveBeenCalledWith(null);
    });
    await waitFor(() => {
      expect(screen.getByTestId('password-expiry-select')).toHaveValue('');
    });
  });

  it('toasts the backend error and keeps the selector value when the save fails', async () => {
    mockIdentityHook();
    mockGetSettings.mockResolvedValue({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        password_expiry_days: 90,
        sync: null,
      },
    });
    mockSetExpiry.mockResolvedValueOnce({ success: false, error: 'Service is locked' });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('password-expiry-select')).toHaveValue('90');
    });

    fireEvent.change(screen.getByTestId('password-expiry-select'), {
      target: { value: '365' },
    });

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('Service is locked');
    });
    expect(mockSetExpiry).toHaveBeenCalledWith(365);
  });

  it('opens the change-password dialog and locks the service after rotation', async () => {
    const lockService = jest.fn().mockResolvedValue(undefined);
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
      lockService,
    });
    mockSetExpiry.mockResolvedValue({
      success: true,
      data: { features: { ...DEFAULT_FEATURE_FLAGS }, password_expiry_days: null, sync: null },
    });
    mockChangePw.mockResolvedValue({ success: true, data: true });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    // The manual password change uses the non-forced modal: cancellable, and the old password is not prefilled
    fireEvent.click(screen.getByTestId('change-password-button'));
    expect(screen.getByTestId('change-password-modal')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '取消' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('当前密码'), {
      target: { value: 'old-pw' },
    });
    fireEvent.change(screen.getByLabelText('新密码'), { target: { value: 'new-pw' } });
    fireEvent.change(screen.getByLabelText('确认新密码'), {
      target: { value: 'new-pw' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '修改密码' }));
    });

    await waitFor(() => {
      expect(mockChangePw).toHaveBeenCalledWith('old-pw', 'new-pw', undefined);
    });
    // A successful password change -> back to the lock screen (the old session key in state.service is already invalidated)
    await waitFor(() => {
      expect(lockService).toHaveBeenCalledTimes(1);
    });
    expect(toast.success).toHaveBeenCalledWith('主密码已修改——请重新登录');
    expect(screen.queryByTestId('change-password-modal')).not.toBeInTheDocument();
  });

  it('reports password-expiry policy save failures', async () => {
    mockIdentityHook();
    mockSetExpiry.mockResolvedValue({ success: false, error: 'locked' });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.change(screen.getByTestId('password-expiry-select'), { target: { value: '30' } });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('locked');
    });

    // IPC exception branch (896)
    mockSetExpiry.mockRejectedValueOnce(new Error('ipc gone'));
    fireEvent.change(screen.getByTestId('password-expiry-select'), { target: { value: '60' } });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
  });

  it('cancels the change-master-password modal without rotating', async () => {
    mockIdentityHook();
    mockGetSettings.mockResolvedValue({ success: true, data: null });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.click(screen.getByTestId('change-password-button'));
    const modal = await screen.findByTestId('change-password-modal');
    expect(mockChangePw).not.toHaveBeenCalled();
    fireEvent.click(within(modal).getByText('取消'));
    await waitFor(() => {
      expect(screen.queryByTestId('change-password-modal')).not.toBeInTheDocument();
    });
  });
});
