import { setupMocks, mockGetTravelStatus, mockSetTravelMarked, mockEnterTravel, mockExitTravel, mockReauthVerify, openIdentitiesTab, typeTravel, typeTravelConfirm, travelHook } from './shared';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import { usePersonaService } from '@/hooks/usePersonaService';
import toast from 'react-hot-toast';

describe('SettingsModal travel', () => {
  setupMocks();

  it('renders the travel enter button while inactive and exit while active', async () => {
    travelHook();

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-enter-button')).toBeInTheDocument();
    });
    expect(screen.queryByTestId('travel-exit-button')).not.toBeInTheDocument();

    // In the active state it shows the exit button instead
    mockGetTravelStatus.mockResolvedValue({
      success: true,
      data: {
        active: true,
        entered_at: '2026-09-22T08:00:00Z',
        sidecar_exists: true,
        inconsistent: false,
      },
    });
    await act(async () => {});
    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-exit-button')).toBeInTheDocument();
    });
  });

  it('shows the inconsistent warning when the sidecar is gone', async () => {
    travelHook();
    mockGetTravelStatus.mockResolvedValue({
      success: true,
      data: { active: true, entered_at: null, sidecar_exists: false, inconsistent: true },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });

    await waitFor(() => {
      expect(screen.getByTestId('travel-inconsistent-warning')).toHaveTextContent('sidecar');
    });
  });

  it('enters travel mode with a matched passphrase and reloads identities', async () => {
    const loadIdentities = travelHook();
    mockEnterTravel.mockResolvedValue({
      success: true,
      data: { identities: 2, credentials: 5, attachments: 0, passkeys: 0, wallets: 0, history_rows: 0, files: 0 },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-enter-button')).toBeEnabled();
    });
    fireEvent.click(screen.getByTestId('travel-enter-button'));

    // Passphrase modal mode=set: typed twice
    expect(screen.getByTestId('travel-passphrase-modal')).toBeInTheDocument();
    expect(mockEnterTravel).not.toHaveBeenCalled();

    typeTravel('travel-pw');
    typeTravelConfirm('different');
    fireEvent.click(screen.getByTestId('travel-passphrase-submit'));
    await act(async () => {});
    expect(mockEnterTravel).not.toHaveBeenCalled();
    expect(screen.getByTestId('travel-passphrase-error')).toHaveTextContent('两次输入的口令不一致');

    typeTravelConfirm('travel-pw');
    await act(async () => {
      fireEvent.click(screen.getByTestId('travel-passphrase-submit'));
    });

    await waitFor(() => {
      expect(mockEnterTravel).toHaveBeenCalledWith('travel-pw');
    });
    await waitFor(() => {
      expect(loadIdentities).toHaveBeenCalled();
    });
    await waitFor(() => {
      expect(toast.success).toHaveBeenCalledWith('旅行模式已开启——2 个身份已移出本设备');
    });
    expect(screen.queryByTestId('travel-passphrase-modal')).not.toBeInTheDocument();
  });

  it('exits travel mode; a wrong passphrase stays in the modal for retry', async () => {
    travelHook();
    mockGetTravelStatus.mockResolvedValue({
      success: true,
      data: { active: true, entered_at: null, sidecar_exists: true, inconsistent: false },
    });
    mockExitTravel.mockResolvedValueOnce({ success: false, error: 'passphrase is wrong' });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-exit-button')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId('travel-exit-button'));

    // mode=enter: typed once
    expect(screen.queryByTestId('travel-passphrase-confirm-input')).not.toBeInTheDocument();
    typeTravel('wrong-pw');
    await act(async () => {
      fireEvent.click(screen.getByTestId('travel-passphrase-submit'));
    });

    await waitFor(() => {
      expect(mockExitTravel).toHaveBeenCalledWith('wrong-pw');
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-passphrase-error')).toHaveTextContent(
        'passphrase is wrong',
      );
    });
    expect(screen.getByTestId('travel-passphrase-modal')).toBeInTheDocument();

    // Retrying in place with the corrected passphrase succeeds
    mockExitTravel.mockResolvedValueOnce({
      success: true,
      data: { identities: 1, credentials: 0, attachments: 0, passkeys: 0, wallets: 0, history_rows: 0, files: 0 },
    });
    typeTravel('right-pw');
    await act(async () => {
      fireEvent.click(screen.getByTestId('travel-passphrase-submit'));
    });
    await waitFor(() => {
      expect(screen.queryByTestId('travel-passphrase-modal')).not.toBeInTheDocument();
    });
  });

  it('interrupts enter with REAUTH_REQUIRED, verifies, and reopens the passphrase modal', async () => {
    travelHook();
    mockEnterTravel.mockResolvedValueOnce({
      success: false,
      error_code: 'REAUTH_REQUIRED',
      error: 'Re-authentication required',
    });
    mockReauthVerify.mockResolvedValueOnce({ success: true, data: true });
    mockEnterTravel.mockResolvedValueOnce({
      success: true,
      data: { identities: 1, credentials: 0, attachments: 0, passkeys: 0, wallets: 0, history_rows: 0, files: 0 },
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-enter-button')).toBeEnabled();
    });
    fireEvent.click(screen.getByTestId('travel-enter-button'));
    typeTravel('travel-pw');
    typeTravelConfirm('travel-pw');
    await act(async () => {
      fireEvent.click(screen.getByTestId('travel-passphrase-submit'));
    });

    // Sensitive-operation gate: the passphrase modal collapses and the master-password re-verification is raised
    await waitFor(() => {
      expect(screen.getByTestId('reauth-modal')).toBeInTheDocument();
    });
    expect(screen.queryByTestId('travel-passphrase-modal')).not.toBeInTheDocument();

    fireEvent.change(screen.getByTestId('reauth-modal').querySelector('input') as HTMLInputElement, {
      target: { value: 'master-pw' },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '确认' }));
    });

    // Verification passes -> the passphrase modal reopens for the original intent (enter) and the travel passphrase must be re-entered
    await waitFor(() => {
      expect(mockReauthVerify).toHaveBeenCalledWith('master-pw');
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-passphrase-modal')).toBeInTheDocument();
    });
    expect((screen.getByTestId('travel-passphrase-input') as HTMLInputElement).value).toBe('');
    expect(mockEnterTravel).toHaveBeenCalledTimes(1);
  });

  // -------------------------------------------------------------------------
  // The travel-marker toggle in the identity edit form (applies immediately)
  // -------------------------------------------------------------------------

  it('toggles the identity travel mark immediately and reloads', async () => {
    const identity = {
      id: 'id-1',
      name: 'Work',
      identity_type: 'Work',
      description: '',
      email: '',
      phone: '',
      tags: [],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
      is_active: true,
      travel_marked: false,
    } as any;
    const loadIdentities = jest.fn().mockResolvedValue(undefined);
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [identity],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
      lockService: jest.fn(),
      loadIdentities,
    });
    mockSetTravelMarked.mockResolvedValue({ success: true, data: true });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    openIdentitiesTab();
    fireEvent.click(screen.getByTitle('编辑'));

    const toggle = await screen.findByTestId('travel-mark-toggle-id-1');
    expect(toggle).toHaveAttribute('aria-checked', 'false');

    await act(async () => {
      fireEvent.click(toggle);
    });

    await waitFor(() => {
      expect(mockSetTravelMarked).toHaveBeenCalledWith('id-1', true);
    });
    await waitFor(() => {
      expect(loadIdentities).toHaveBeenCalled();
    });
  });

  it('keeps the travel modal open on a non-reauth failure and closes it', async () => {
    travelHook();
    // mockReset clears the mockResolvedValueOnce queue left over from earlier cases
    // (clearAllMocks does not clear the once queue; the REAUTH case's "success" once would drift here)
    mockEnterTravel.mockReset();
    mockEnterTravel.mockResolvedValueOnce({ success: false, error: 'denied' });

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
      expect(screen.getByTestId('travel-passphrase-error')).toHaveTextContent('denied');
    });
    // The modal stays open for a retry; closing exits the edit state
    expect(screen.getByTestId('travel-passphrase-modal')).toBeInTheDocument();

    // IPC exception branch (991)
    mockEnterTravel.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('travel-passphrase-submit'));
    });
    await waitFor(() => {
      expect(screen.getByTestId('travel-passphrase-error')).toHaveTextContent('旅行模式操作失败');
    });

    fireEvent.click(within(screen.getByTestId('travel-passphrase-modal')).getByText('取消'));
    expect(screen.queryByTestId('travel-passphrase-modal')).not.toBeInTheDocument();
  });

  it('reports travel-mark failures and keeps the editor open', async () => {
    const identity = {
      id: 'id-1',
      name: 'Work',
      identity_type: 'Work',
      description: '',
      email: '',
      phone: '',
      tags: [],
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
      is_active: true,
      travel_marked: false,
    } as any;
    const loadIdentities = jest.fn().mockResolvedValue(undefined);
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [identity],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
      lockService: jest.fn(),
      loadIdentities,
    });
    mockSetTravelMarked.mockResolvedValueOnce({ success: false, error: 'locked' });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    openIdentitiesTab();
    fireEvent.click(screen.getByTitle('编辑'));
    const toggle = await screen.findByTestId('travel-mark-toggle-id-1');

    await act(async () => {
      fireEvent.click(toggle);
    });
    await waitFor(() => {
      expect(toast.error).toHaveBeenCalledWith('locked');
    });
    expect(loadIdentities).not.toHaveBeenCalled();

    mockSetTravelMarked.mockRejectedValueOnce(new Error('ipc gone'));
    await act(async () => {
      fireEvent.click(screen.getByTestId('travel-mark-toggle-id-1'));
    });
    await waitFor(() => {
      // The catch branch uses the i18n copy rather than err.message (same user-facing policy as the failure response)
      expect(toast.error).toHaveBeenCalledWith('旅行标记保存失败');
    });
  });
});
