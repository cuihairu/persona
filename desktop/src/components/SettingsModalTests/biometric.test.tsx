import { setupMocks, mockBiometricStatus, mockBiometricEnable, mockBiometricDisable, mockEnterTravel, mockReauthVerify, typeTravel, typeTravelConfirm, mockIdentityHook, travelHook } from './shared';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import toast from 'react-hot-toast';

describe('SettingsModal biometric', () => {
  setupMocks();

  // -------------------------------------------------------------------------
  // Biometric unlock section (on = ReauthModal verifies the password; off = disables directly)
  // -------------------------------------------------------------------------

  it('disables the biometric switch with an unavailable hint when the OS lacks support', async () => {
    mockIdentityHook();

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    const toggle = await screen.findByTestId('biometric-toggle');
    expect(toggle).toBeDisabled();
    expect(toggle).toHaveAttribute('aria-checked', 'false');
    // After the status is written back it switches to the unavailable hint (while loading it shows the plain hint)
    await waitFor(() => {
      expect(toggle.closest('div')).toHaveTextContent('当前系统不支持或未配置生物识别');
    });
  });

  it('enables biometric through the reauth modal and adopts the returned status', async () => {
    mockIdentityHook();
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: true, enabled: false, platform: 'linux-polkit' },
    });
    mockBiometricEnable.mockResolvedValue({
      success: true,
      data: { available: true, enabled: true, platform: 'linux-polkit' },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    const toggle = await screen.findByTestId('biometric-toggle');
    await waitFor(() => expect(toggle).toBeEnabled());
    fireEvent.click(toggle);

    // Enabling first verifies the master password (ReauthModal); it does not call enable directly
    const modal = screen.getByTestId('reauth-modal');
    expect(mockBiometricEnable).not.toHaveBeenCalled();
    fireEvent.change(modal.querySelector('input') as HTMLInputElement, {
      target: { value: 'master-pw' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });

    await waitFor(() => {
      expect(mockBiometricEnable).toHaveBeenCalledWith('master-pw');
    });
    await waitFor(() => {
      expect(screen.getByTestId('biometric-toggle')).toHaveAttribute('aria-checked', 'true');
    });
    expect(toast.success).toHaveBeenCalledWith('指纹解锁已开启');
    expect(screen.queryByTestId('reauth-modal')).not.toBeInTheDocument();
  });

  it('keeps the reauth modal open with the backend error when enable fails', async () => {
    mockIdentityHook();
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: true, enabled: false, platform: 'linux-polkit' },
    });
    mockBiometricEnable.mockResolvedValue({
      success: false,
      error: 'Invalid master password',
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    const toggle = await screen.findByTestId('biometric-toggle');
    await waitFor(() => expect(toggle).toBeEnabled());
    fireEvent.click(toggle);

    const modal = screen.getByTestId('reauth-modal');
    fireEvent.change(modal.querySelector('input') as HTMLInputElement, {
      target: { value: 'wrong-pw' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });

    // Wrong password: the error stays inside the modal for an in-place retry and the toggle does not flip
    await waitFor(() => {
      expect(screen.getByTestId('reauth-error')).toHaveTextContent('Invalid master password');
    });
    expect(screen.getByTestId('biometric-toggle')).toHaveAttribute('aria-checked', 'false');
  });

  it('shows the hardware-bound tier line after enabling on a hardware platform', async () => {
    mockIdentityHook();
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: true, enabled: false, platform: 'touch-id', wrap_tier: 'hardware-bound' },
    });
    mockBiometricEnable.mockResolvedValue({
      success: true,
      data: { available: true, enabled: true, platform: 'touch-id', wrap_tier: 'hardware-bound' },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    const toggle = await screen.findByTestId('biometric-toggle');
    await waitFor(() => expect(toggle).toBeEnabled());
    fireEvent.click(toggle);

    const modal = screen.getByTestId('reauth-modal');
    fireEvent.change(modal.querySelector('input') as HTMLInputElement, {
      target: { value: 'master-pw' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });

    // Once enabled it shows the hardware-bound tier row (the key is wrapped by hardware, not password-escrowed)
    await waitFor(() => {
      expect(screen.getByTestId('biometric-tier')).toHaveTextContent('硬件绑定');
    });
  });

  it('shows the os-gate tier line on platforms without hardware wrapping', async () => {
    mockIdentityHook();
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: true, enabled: true, platform: 'linux-polkit', wrap_tier: 'os-gate' },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await waitFor(() => {
      expect(screen.getByTestId('biometric-tier')).toHaveTextContent('仅系统门禁');
    });
  });

  it('disables biometric without a password prompt', async () => {
    mockIdentityHook();
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: true, enabled: true, platform: 'linux-polkit' },
    });
    mockBiometricDisable.mockResolvedValue({
      success: true,
      data: { available: true, enabled: false, platform: 'linux-polkit' },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    const toggle = await screen.findByTestId('biometric-toggle');
    await waitFor(() => expect(toggle).toHaveAttribute('aria-checked', 'true'));
    // The tightening operation has no password gate: one click deletes the keyring entry outright
    await act(async () => {
      fireEvent.click(toggle);
    });

    await waitFor(() => {
      expect(mockBiometricDisable).toHaveBeenCalledTimes(1);
    });
    expect(screen.queryByTestId('reauth-modal')).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByTestId('biometric-toggle')).toHaveAttribute('aria-checked', 'false');
    });
    expect(toast.success).toHaveBeenCalledWith('指纹解锁已关闭');
  });

  it('reports biometric disable failures', async () => {
    mockIdentityHook();
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: true, enabled: true, platform: 'linux-polkit' },
    });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    const toggle = await screen.findByTestId('biometric-toggle');
    await waitFor(() => expect(toggle).toHaveAttribute('aria-checked', 'true'));

    mockBiometricDisable.mockResolvedValueOnce({ success: false, error: 'hw error' });
    await act(async () => {
      fireEvent.click(toggle);
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('hw error');
    });

    mockBiometricDisable.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('biometric-toggle'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
  });

  it('surfaces the enable failure inside the reauth modal and closes it', async () => {
    mockIdentityHook();
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: true, enabled: false, platform: 'linux-polkit' },
    });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    const toggle = await screen.findByTestId('biometric-toggle');
    await waitFor(() => expect(toggle).toHaveAttribute('aria-checked', 'false'));
    fireEvent.click(toggle);

    const reauth = await screen.findByTestId('reauth-modal');
    fireEvent.change(reauth.querySelector('input') as HTMLInputElement, {
      target: { value: 'master-pw' },
    });
    mockBiometricEnable.mockResolvedValueOnce({ success: false, error: 'nope' });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });
    await waitFor(() => {
      expect(within(reauth).getByTestId('reauth-error')).toHaveTextContent('nope');
    });

    // IPC exception branch (952)
    fireEvent.change(reauth.querySelector('input') as HTMLInputElement, {
      target: { value: 'again' },
    });
    mockBiometricEnable.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });
    await waitFor(() => {
      expect(within(reauth).getByTestId('reauth-error')).toHaveTextContent('指纹解锁设置失败');
    });

    // Closes the re-verification window (1132): usability restored
    fireEvent.click(within(reauth).getByText('取消'));
    await waitFor(() => {
      expect(screen.queryByTestId('reauth-modal')).not.toBeInTheDocument();
    });
  });

  it('reports reauth verification failures inside the reauth modal', async () => {
    travelHook();
    mockEnterTravel.mockReset();
    mockReauthVerify.mockReset();
    mockEnterTravel.mockResolvedValueOnce({
      success: false,
      error_code: 'REAUTH_REQUIRED',
      error: 'Re-authentication required',
    });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-enter-button')).toBeEnabled();
    });
    fireEvent.click(screen.getByTestId('travel-enter-button'));
    typeTravel('pw');
    typeTravelConfirm('pw');
    await act(async () => {
      fireEvent.click(screen.getByTestId('travel-passphrase-submit'));
    });
    await waitFor(() => {
      expect(screen.getByTestId('reauth-modal')).toBeInTheDocument();
    });

    const reauth = screen.getByTestId('reauth-modal');
    fireEvent.change(reauth.querySelector('input') as HTMLInputElement, {
      target: { value: 'bad-pw' },
    });
    mockReauthVerify.mockResolvedValueOnce({ success: false, error: 'bad passphrase' });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });
    await waitFor(() => {
      expect(within(reauth).getByTestId('reauth-error')).toHaveTextContent('bad passphrase');
    });
    // Re-verification failed: the passphrase modal does not reopen (stay in reauth)
    expect(screen.queryByTestId('travel-passphrase-modal')).not.toBeInTheDocument();

    // IPC exception -> the generic operation-failed copy
    fireEvent.change(reauth.querySelector('input') as HTMLInputElement, {
      target: { value: 'again' },
    });
    mockReauthVerify.mockRejectedValueOnce(new Error('net'));
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });
    await waitFor(() => {
      expect(within(reauth).getByTestId('reauth-error')).toHaveTextContent('旅行模式操作失败');
    });

    // Closes the re-verification window (1162-1163)
    fireEvent.click(within(reauth).getByText('取消'));
    await waitFor(() => {
      expect(screen.queryByTestId('reauth-modal')).not.toBeInTheDocument();
    });
  });
});
