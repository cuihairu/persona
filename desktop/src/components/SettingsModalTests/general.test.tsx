import { setupMocks, mockSetFlags, mockSetLocale, mockSetTrayLocale, mockIdentityHook } from './shared';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import i18n from '@/i18n';
import { usePersonaService } from '@/hooks/usePersonaService';
import { useAppStore } from '@/stores/appStore';
import toast from 'react-hot-toast';

describe('SettingsModal general', () => {
  setupMocks();

  it('renders nothing when closed', () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });

    const { container } = render(<SettingsModal isOpen={false} onClose={() => {}} />);
    expect(container.firstChild).toBeNull();
  });

  it('shows the general pane with feature-flag switches by default', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    // Default tab: the four General toggles (all off out of the box), identity section not visible
    expect(screen.getByRole('tab', { name: '通用' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('switch', { name: 'SSH Agent' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(screen.getByRole('switch', { name: '钱包' })).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByRole('switch', { name: '通行密钥' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(screen.getByTestId('feature-toggle-passkeys').closest('div')).toHaveTextContent(
      '下次解锁时生效',
    );
    expect(screen.getByRole('switch', { name: '站点图标' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
    expect(screen.getByTestId('feature-toggle-fetch_favicons').closest('div')).toHaveTextContent(
      '默认关闭——未开启前不会有任何网络请求',
    );
    expect(screen.queryByText('还没有身份。')).not.toBeInTheDocument();
  });

  it('renders the theme picker with the current preference checked', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    useAppStore.setState({ theme: 'dark' });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    expect(screen.getByRole('radiogroup', { name: '外观' })).toBeInTheDocument();
    expect(screen.getByTestId('theme-option-system')).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByTestId('theme-option-light')).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByTestId('theme-option-dark')).toHaveAttribute('aria-checked', 'true');
  });

  it('writes the theme preference to the store without touching feature flags', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.click(screen.getByTestId('theme-option-dark'));
    expect(useAppStore.getState().theme).toBe('dark');

    fireEvent.click(screen.getByTestId('theme-option-light'));
    expect(useAppStore.getState().theme).toBe('light');

    // Theme and the feature toggles are independent (the component only writes the store; the html class is applied by useTheme at the App layer)
    expect(mockSetFlags).not.toHaveBeenCalled();
  });

  it('pushes new-language tray labels to the backend right after a locale switch', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    mockSetLocale.mockResolvedValue({ success: true, data: {} });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    // Starts at zh-CN: after selecting en, the tray copy must be the real English values --
    // the component-level t is a getFixedT snapshot of the old language, and misusing it here would push the Chinese labels back
    fireEvent.change(screen.getByTestId('locale-select'), { target: { value: 'en' } });

    await waitFor(() => {
      expect(mockSetLocale).toHaveBeenCalledWith('en');
      expect(mockSetTrayLocale).toHaveBeenCalledWith({
        open: 'Open Persona',
        quickAccess: 'Quick Access',
        generator: 'Password Generator',
        lock: 'Lock',
        quit: 'Quit',
      });
    });
    expect(mockSetTrayLocale).toHaveBeenCalledTimes(1);

    // The real i18n singleton is shared across cases: switch back to zh-CN to reset (setupTests' base locale)
    await act(async () => {
      await i18n.changeLanguage('zh-CN');
    });
  });

  it('rolls back the locale switch and skips the tray push when persistence fails', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    mockSetLocale.mockResolvedValue({ success: false, error: 'Service is locked' });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.change(screen.getByTestId('locale-select'), { target: { value: 'en' } });

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('Service is locked');
    });
    expect(mockSetTrayLocale).not.toHaveBeenCalled();
    expect(screen.getByTestId('locale-select')).toHaveValue('zh-CN');

    await act(async () => {
      await i18n.changeLanguage('zh-CN');
    });
  });

  // Deep-review Major regression (2026-11-13): locale-change writes are serialized -- while the first
  // write is in flight the second must queue, and a late failure rolls back only itself, never the later success.
  it('serializes stacked locale switches so a late failure cannot roll back a newer one', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    let rejectFirst!: (e: Error) => void;
    mockSetLocale
      .mockImplementationOnce(
        () =>
          new Promise((_resolve, reject) => {
            rejectFirst = reject;
          }),
      )
      .mockResolvedValueOnce({ success: true, data: {} });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.change(screen.getByTestId('locale-select'), { target: { value: 'en' } });
    // Flush the head microtask of the chain: the first write has been issued (optimistic + IPC call, still in flight)
    await act(async () => {});
    // First write in flight: the second must queue and never run concurrently carrying a stale baseline
    fireEvent.change(screen.getByTestId('locale-select'), { target: { value: 'zh-CN' } });
    expect(mockSetLocale).toHaveBeenCalledTimes(1);

    await act(async () => {
      rejectFirst(new Error('first failed'));
    });

    await waitFor(() => {
      expect(mockSetLocale).toHaveBeenCalledTimes(2);
    });
    expect(mockSetLocale).toHaveBeenLastCalledWith('zh-CN');
    // It finally rests at the second write's target locale; the first write's late failure only toasts
    expect(screen.getByTestId('locale-select')).toHaveValue('zh-CN');
    expect(toast.error).toHaveBeenCalledWith('first failed');

    await act(async () => {
      await i18n.changeLanguage('zh-CN');
    });
  });

  it('toggles a flag optimistically and adopts the server truth', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    // The server confirms all three bits together (e.g. because of a change elsewhere): the return value wins
    mockSetFlags.mockResolvedValueOnce({
      success: true,
      data: {
        encryption_enabled: true,
        auto_backup_hours: 24,
        backup_retention_count: 7,
        session_timeout_seconds: 3600,
        require_confirmation: true,
        default_identity_type: 'personal',
        features: { ssh_agent: true, wallet: true, passkeys: true, fetch_favicons: true },
      },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.click(screen.getByTestId('feature-toggle-ssh_agent'));

    await waitFor(() => {
      expect(mockSetFlags).toHaveBeenCalledWith({
        ssh_agent: true,
        wallet: false,
        passkeys: false,
        fetch_favicons: false,
      });
    });
    await waitFor(() => {
      // Server truth (all on) overrides the optimistic value
      expect(useAppStore.getState().featureFlags).toEqual({
        ssh_agent: true,
        wallet: true,
        passkeys: true,
        fetch_favicons: true,
      });
    });
    expect(screen.getByRole('switch', { name: 'SSH Agent' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    expect(toast.error).not.toHaveBeenCalled();
  });

  it('rolls back the optimistic toggle and toasts when the save fails', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    mockSetFlags.mockRejectedValueOnce(new Error('ipc down'));

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.click(screen.getByTestId('feature-toggle-wallet'));

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc down');
    });
    // Rolls back to the factory all-off state
    expect(useAppStore.getState().featureFlags).toEqual({
      ssh_agent: false,
      wallet: false,
      passkeys: false,
      fetch_favicons: false,
    });
    expect(screen.getByRole('switch', { name: '钱包' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
  });

  // Deep-review Major regression (2026-11-13): feature-flag writes are serialized -- a slow first-write
  // failure must not roll back the second write's success; the second write's baseline is the latest truth after the first rollback.
  it('serializes stacked feature toggles so a late failure cannot roll back a newer save', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    let rejectFirst!: (e: Error) => void;
    mockSetFlags
      .mockImplementationOnce(
        () =>
          new Promise((_resolve, reject) => {
            rejectFirst = reject;
          }),
      )
      .mockResolvedValueOnce({
        success: true,
        data: {
          features: { ssh_agent: false, wallet: true, passkeys: false, fetch_favicons: false },
        },
      });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.click(screen.getByTestId('feature-toggle-ssh_agent'));
    // Flush the head microtask of the chain: the first write has been issued (optimistic + IPC call, still in flight)
    await act(async () => {});
    // First write in flight: the second must queue
    fireEvent.click(screen.getByTestId('feature-toggle-wallet'));
    expect(mockSetFlags).toHaveBeenCalledTimes(1);

    await act(async () => {
      rejectFirst(new Error('first failed'));
    });

    // The second write baselines on the post-rollback truth: wallet is on by itself
    await waitFor(() => {
      expect(mockSetFlags).toHaveBeenLastCalledWith({
        ssh_agent: false,
        wallet: true,
        passkeys: false,
        fetch_favicons: false,
      });
    });
    await waitFor(() => {
      expect(useAppStore.getState().featureFlags).toEqual({
        ssh_agent: false,
        wallet: true,
        passkeys: false,
        fetch_favicons: false,
      });
    });
    expect(toast.error).toHaveBeenCalledWith('first failed');
    expect(screen.getByRole('switch', { name: '钱包' })).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByRole('switch', { name: 'SSH Agent' })).toHaveAttribute(
      'aria-checked',
      'false',
    );
  });

  it('rolls back with the backend error message when the save is refused', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    mockSetFlags.mockResolvedValueOnce({ success: false, error: 'Service is locked' });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.click(screen.getByTestId('feature-toggle-passkeys'));

    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('Service is locked');
    });
    expect(useAppStore.getState().featureFlags.passkeys).toBe(false);
  });

  it('rolls back the locale switch when the IPC call rejects', async () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
    mockSetLocale.mockRejectedValueOnce(new Error('ipc gone'));

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    fireEvent.change(screen.getByTestId('locale-select'), { target: { value: 'en' } });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('ipc gone');
    });
    expect(mockSetTrayLocale).not.toHaveBeenCalled();
    expect(screen.getByTestId('locale-select')).toHaveValue('zh-CN');

    await act(async () => {
      await i18n.changeLanguage('zh-CN');
    });
  });

  it('closes the modal when the backdrop is clicked outside the panel', () => {
    mockIdentityHook();
    const onClose = jest.fn();
    const { container } = render(<SettingsModal isOpen={true} onClose={onClose} />);
    // The outer backdrop is itself the event target (target === currentTarget) -> onClose
    fireEvent.mouseDown(container.firstChild as Element);
    expect(onClose).toHaveBeenCalled();
  });
});
