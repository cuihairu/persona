import { setupMocks, mockGetSettings, mockSetSync, mockTokenPresent, mockSyncJoin, mockIdentityHook, openSyncConfigForm } from './shared';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import { DEFAULT_FEATURE_FLAGS } from '@/stores/appStore';
import toast from 'react-hot-toast';

describe('SettingsModal syncConfig', () => {
  setupMocks();

  it('loads the saved sync config and keeps the stored token masked', async () => {
    mockIdentityHook();
    // The backend's sync.server_token always returns an empty string (the real value lives in the OS keyring);
    // the placeholder is driven by the sync_token_present existence query
    mockGetSettings.mockResolvedValue({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        sync: { enabled: true, server_url: 'https://sync.example.com', server_token: '' },
      },
    });
    mockTokenPresent.mockResolvedValue({ success: true, data: true });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await waitFor(() => {
      expect(screen.getByTestId('sync-url-input')).toHaveValue('https://sync.example.com');
    });
    expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'true');
    // The token is never written back into the input (keeps it out of long-lived frontend memory); the placeholder signals one is stored
    const tokenInput = screen.getByTestId('sync-token-input') as HTMLInputElement;
    expect(tokenInput.type).toBe('password');
    expect(tokenInput.value).toBe('');
    await waitFor(() => {
      expect(tokenInput.placeholder).toContain('留空表示保持不变');
    });
  });

  it('saves sync config, adopts server truth and clears the token field', async () => {
    mockIdentityHook();
    // After saving the placeholder re-queries keyring existence (the new token is stored)
    mockTokenPresent.mockResolvedValue({ success: true, data: true });
    mockSetSync.mockResolvedValueOnce({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        sync: { enabled: true, server_url: 'https://s.example.com', server_token: '' },
      },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    // Enabling the toggle first raises the data-scope disclosure: before confirmation the form never appears and nothing is persisted
    fireEvent.click(screen.getByTestId('sync-toggle'));
    expect(mockSetSync).not.toHaveBeenCalled();
    expect(screen.getByTestId('data-scope-modal')).toBeInTheDocument();
    expect(screen.queryByTestId('sync-url-input')).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId('data-scope-confirm'));
    expect(screen.queryByTestId('data-scope-modal')).not.toBeInTheDocument();

    fireEvent.change(screen.getByTestId('sync-url-input'), {
      target: { value: 'https://s.example.com' },
    });
    fireEvent.change(screen.getByTestId('sync-token-input'), { target: { value: 'fresh-tok' } });
    // The whole save() async chain (IPC mock resolve -> setState -> placeholder re-query) flushes inside act
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-save'));
    });

    await waitFor(() => {
      expect(mockSetSync).toHaveBeenCalledWith({
        enabled: true,
        server_url: 'https://s.example.com',
        server_token: 'fresh-tok',
      });
    });
    // Server truth is written back; the token input clears (empty string = the backend keeps the old value);
    // the placeholder re-queries keyring existence and every microtask flushes inside act
    await waitFor(() => {
      expect(toast.success).toHaveBeenCalledWith('同步设置已保存');
    });
    await act(async () => {});
    await waitFor(() => {
      expect((screen.getByTestId('sync-token-input') as HTMLInputElement).value).toBe('');
    });
    expect(screen.getByTestId('sync-url-input')).toHaveValue('https://s.example.com');
    expect(toast.error).not.toHaveBeenCalled();
  });

  it('refuses to save an enabled config without a server url', async () => {
    mockIdentityHook();

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    fireEvent.click(screen.getByTestId('sync-toggle'));
    fireEvent.click(screen.getByTestId('data-scope-confirm'));
    fireEvent.click(screen.getByTestId('sync-save'));

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('启用同步时必须填写服务器 URL');
    });
    expect(mockSetSync).not.toHaveBeenCalled();
  });

  it('saves immediately when switching an enabled sync off', async () => {
    mockIdentityHook();
    mockGetSettings.mockResolvedValue({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        sync: { enabled: true, server_url: 'https://s.example.com', server_token: '' },
      },
    });
    mockSetSync.mockResolvedValueOnce({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        sync: { enabled: false, server_url: 'https://s.example.com', server_token: '' },
      },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'true');
    });

    // Toggle-off saves immediately: the save() async chain flushes inside act (as in the previous case)
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-toggle'));
    });

    await waitFor(() => {
      expect(mockSetSync).toHaveBeenCalledWith(
        expect.objectContaining({ enabled: false, server_url: 'https://s.example.com' }),
      );
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'false');
    });
  });

  // Deep-review Major regression (2026-11-13): a failed sync disable must not optimistically flip -- the state
  // is written back from server truth only after a successful save; on failure it stays at the real (on) state.
  it('keeps the sync toggle on when switching off fails server-side', async () => {
    mockIdentityHook();
    mockGetSettings.mockResolvedValue({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        sync: { enabled: true, server_url: 'https://s.example.com', server_token: '' },
      },
    });
    mockSetSync.mockRejectedValueOnce(new Error('sync down'));

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'true');
    });

    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-toggle'));
    });

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('sync down');
    });
    expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByTestId('sync-url-input')).toBeInTheDocument();
    expect(mockSetSync).toHaveBeenCalledWith(
      expect.objectContaining({ enabled: false, server_url: 'https://s.example.com' }),
    );
  });

  // -------------------------------------------------------------------------
  // Privacy red line (2026-10 scoping upgrade directive 5): sync is off by default, enabled explicitly, and the
  // data scope is disclosed at enable time; dismissing the disclosure never lets it through (nothing persisted, no join)
  // -------------------------------------------------------------------------

  it('defaults sync off and gates enabling behind the data-scope disclosure', async () => {
    mockIdentityHook();

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    // A fresh workspace (no sync section) -> the toggle defaults to off
    expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'false');

    // Toggling on = disclosure first: nothing persisted and the config form stays collapsed
    fireEvent.click(screen.getByTestId('sync-toggle'));
    expect(screen.getByTestId('data-scope-modal')).toHaveAttribute('data-scope', 'audit');
    expect(screen.queryByTestId('sync-url-input')).not.toBeInTheDocument();
    expect(mockSetSync).not.toHaveBeenCalled();

    // Cancel = stays off
    fireEvent.click(screen.getByTestId('data-scope-cancel'));
    expect(screen.queryByTestId('data-scope-modal')).not.toBeInTheDocument();
    expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'false');
    expect(mockSetSync).not.toHaveBeenCalled();

    // Toggle on again + confirm = expand the form (only saving persists; confirming alone persists nothing)
    fireEvent.click(screen.getByTestId('sync-toggle'));
    fireEvent.click(screen.getByTestId('data-scope-confirm'));
    expect(screen.queryByTestId('data-scope-modal')).not.toBeInTheDocument();
    expect(screen.getByTestId('sync-url-input')).toBeInTheDocument();
    expect(screen.getByTestId('sync-toggle')).toHaveAttribute('aria-checked', 'true');
    expect(mockSetSync).not.toHaveBeenCalled();
  });

  it('skips joining E2EE sync when the disclosure is cancelled and joins after confirming', async () => {
    mockIdentityHook();
    mockSyncJoin.mockResolvedValue({
      success: true,
      data: { device_id: 'dev-new', device_name: '我的笔记本', pending: true },
    });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('sync-device-name-input')).toBeInTheDocument();
    });

    fireEvent.change(screen.getByTestId('sync-device-name-input'), {
      target: { value: '我的笔记本' },
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-join-button'));
    });

    // The disclosure is open and the backend was never called
    expect(screen.getByTestId('data-scope-modal')).toHaveAttribute('data-scope', 'e2ee');
    expect(mockSyncJoin).not.toHaveBeenCalled();

    // Cancel = no join and the disclosure closes
    fireEvent.click(screen.getByTestId('data-scope-cancel'));
    expect(screen.queryByTestId('data-scope-modal')).not.toBeInTheDocument();
    expect(mockSyncJoin).not.toHaveBeenCalled();

    // Only reopening and confirming actually calls the backend
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-join-button'));
    });
    fireEvent.click(screen.getByTestId('data-scope-confirm'));
    await waitFor(() => {
      expect(mockSyncJoin).toHaveBeenCalledWith('我的笔记本');
    });
  });

  it('surfaces sync config save failures and recovers the token placeholder', async () => {
    mockIdentityHook();
    mockGetSettings.mockResolvedValue({ success: true, data: null });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await openSyncConfigForm();

    // Failure response: the toast shows the backend error (144)
    mockSetSync.mockResolvedValueOnce({ success: false, error: 'server said no' });
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-save'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('server said no');
    });

    // IPC exception: the toast shows the exception message (147)
    mockSetSync.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-save'));
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });

    // The keyring existence query fails after a successful save: the placeholder falls back to placeholder copy instead of freezing (99)
    mockSetSync.mockResolvedValueOnce({
      success: true,
      data: {
        features: { ...DEFAULT_FEATURE_FLAGS },
        sync: { enabled: true, server_url: 'https://s.example.com', server_token: '' },
      },
    });
    mockTokenPresent.mockRejectedValueOnce(new Error('keyring unavailable'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('sync-save'));
    });
    await waitFor(() => {
      expect(toast.success).toHaveBeenCalledWith('同步设置已保存');
    });
    expect(screen.getByTestId('sync-token-input')).toHaveAttribute('placeholder', 'API 令牌');
  });
});
