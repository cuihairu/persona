import { fireEvent, screen, waitFor } from '@testing-library/react';
import { usePersonaService } from '@/hooks/usePersonaService';
import { personaAPI } from '@/utils/api';
import { useAppStore, DEFAULT_FEATURE_FLAGS } from '@/stores/appStore';

jest.mock('@/hooks/usePersonaService', () => ({
  usePersonaService: jest.fn(),
}));

jest.mock('@/utils/api', () => ({
  personaAPI: {
    setFeatureFlags: jest.fn(),
    getWorkspaceSettings: jest.fn(),
    setSyncConfig: jest.fn(),
    syncTokenPresent: jest.fn(),
    setPasswordExpiry: jest.fn(),
    changeMasterPassword: jest.fn(),
    biometricStatus: jest.fn(),
    biometricEnable: jest.fn(),
    biometricDisable: jest.fn(),
    getTravelStatus: jest.fn(),
    setTravelMarked: jest.fn(),
    enterTravelMode: jest.fn(),
    exitTravelMode: jest.fn(),
    reauthVerify: jest.fn(),
    // The Connect local-automation section (the section after SecurityPane)
    connectServerStatus: jest.fn(),
    connectServerStart: jest.fn(),
    connectServerStop: jest.fn(),
    connectTokenList: jest.fn(),
    connectTokenCreate: jest.fn(),
    connectTokenRevoke: jest.fn(),
    getIdentities: jest.fn(),
    // E2EE sync device management
    syncDeviceStatus: jest.fn(),
    syncJoin: jest.fn(),
    syncLeave: jest.fn(),
    syncListDevices: jest.fn(),
    syncSetDeviceRemark: jest.fn(),
    syncAuthorize: jest.fn(),
    syncRevoke: jest.fn(),
    syncNow: jest.fn(),
    syncStatus: jest.fn(),
    syncRotate: jest.fn(),
    syncConflictsList: jest.fn(),
    syncConflictResolve: jest.fn(),
    // SSH goes through the persona agent (the IdentityAgent anchor block in ~/.ssh/config)
    sshAgentIntegrationStatus: jest.fn(),
    sshAgentIntegrationEnable: jest.fn(),
    sshAgentIntegrationDisable: jest.fn(),
    // Locale switching (GeneralPane's locale-select) and the tray-copy push that follows
    setLocale: jest.fn(),
    setTrayLocale: jest.fn().mockResolvedValue({ success: true, data: true }),
  },
}));

jest.mock('react-hot-toast', () => ({
  __esModule: true,
  default: { success: jest.fn(), error: jest.fn() },
}));

const mockSetFlags = personaAPI.setFeatureFlags as jest.Mock;

const mockSetLocale = personaAPI.setLocale as jest.Mock;

const mockSetTrayLocale = personaAPI.setTrayLocale as jest.Mock;

const mockGetSettings = personaAPI.getWorkspaceSettings as jest.Mock;

const mockSetSync = personaAPI.setSyncConfig as jest.Mock;

const mockTokenPresent = personaAPI.syncTokenPresent as jest.Mock;

const mockSetExpiry = personaAPI.setPasswordExpiry as jest.Mock;

const mockChangePw = personaAPI.changeMasterPassword as jest.Mock;

const mockBiometricStatus = personaAPI.biometricStatus as jest.Mock;

const mockBiometricEnable = personaAPI.biometricEnable as jest.Mock;

const mockBiometricDisable = personaAPI.biometricDisable as jest.Mock;

const mockGetTravelStatus = personaAPI.getTravelStatus as jest.Mock;

const mockSetTravelMarked = personaAPI.setTravelMarked as jest.Mock;

const mockEnterTravel = personaAPI.enterTravelMode as jest.Mock;

const mockExitTravel = personaAPI.exitTravelMode as jest.Mock;

const mockReauthVerify = personaAPI.reauthVerify as jest.Mock;

const mockConnectStatus = personaAPI.connectServerStatus as jest.Mock;

const mockConnectList = personaAPI.connectTokenList as jest.Mock;

const mockGetIdentities = personaAPI.getIdentities as jest.Mock;

const mockSyncStatus = personaAPI.syncDeviceStatus as jest.Mock;

const mockSyncJoin = personaAPI.syncJoin as jest.Mock;

const mockSyncLeave = personaAPI.syncLeave as jest.Mock;

const mockSyncList = personaAPI.syncListDevices as jest.Mock;

const mockSyncSetRemark = personaAPI.syncSetDeviceRemark as jest.Mock;

const mockSyncAuthorize = personaAPI.syncAuthorize as jest.Mock;

const mockSyncRevoke = personaAPI.syncRevoke as jest.Mock;

const mockSyncNow = personaAPI.syncNow as jest.Mock;

const mockSyncStatusReport = personaAPI.syncStatus as jest.Mock;

const mockSyncRotate = personaAPI.syncRotate as jest.Mock;

const mockSyncConflictsList = personaAPI.syncConflictsList as jest.Mock;

const inactiveTravel = {
  success: true,
  data: { active: false, entered_at: null, sidecar_exists: false, inconsistent: false },
};

/** Empty settings response (SyncServerPane's initial load) */
const emptySettings = { success: true, data: null };

/** General is visible by default; identity-management cases must first switch to the Identities tab */
const openIdentitiesTab = () => {
  fireEvent.click(screen.getByRole('tab', { name: '身份' }));
};

/** Helper for typing into the travel-passphrase modal */
const typeTravel = (value: string) =>
  fireEvent.change(screen.getByTestId('travel-passphrase-input'), { target: { value } });

const typeTravelConfirm = (value: string) =>
  fireEvent.change(screen.getByTestId('travel-passphrase-confirm-input'), {
    target: { value },
  });

// -------------------------------------------------------------------------
  // Sync-server section
  // -------------------------------------------------------------------------

  const mockIdentityHook = () => {
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
    });
  };

// -------------------------------------------------------------------------
  // Travel mode section (SecurityPane status row + passphrase modal + REAUTH retry)
  // -------------------------------------------------------------------------

  /** Hook mock for the travel cases: carries loadIdentities (reloads the list after a successful enter/exit) */
  const travelHook = () => {
    const loadIdentities = jest.fn().mockResolvedValue(undefined);
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity: jest.fn(),
      isLoading: false,
      lockService: jest.fn(),
      loadIdentities,
    });
    return loadIdentities;
  };

// -------------------------------------------------------------------------
  // E2EE sync device section (SyncDevicesSection)
  // -------------------------------------------------------------------------

  /** Default response for the joined state (the local machine is named laptop) */
  const joinedStatus = {
    success: true,
    data: { joined: true, corrupted: false, device_id: 'dev-self', device_name: 'laptop' },
  };

/** Two devices in the sync group: the local machine authorized + phone awaiting authorization */
  const twoDevices = {
    success: true,
    data: [
      { id: 'dev-self', device_name: 'laptop', created_at: '2026-09-23T00:00:00Z', remark: '', authorized: true, this_device: true },
      { id: 'dev-phone', device_name: 'phone', created_at: '2026-09-23T01:00:00Z', remark: '备用机', authorized: false, this_device: false },
    ],
  };

// -------------------------------------------------------------------------
  // Conflict arbitration entry (phase 3c: syncNow -> conflicts>0 -> banner + arbitration modal)
  // -------------------------------------------------------------------------

  /** SyncConflictsModal.test.tsx fully covers the arbitration modal's data surface; this only verifies
   *  the SettingsModal-side wiring: when syncNow reports conflicts>0 the banner lights up and the modal
   *  opens automatically; no entry appears at conflicts=0. */
  const conflictedList = {
    success: true,
    data: [
      {
        item_id: 'item-1',
        primary: {
          op_id: 'op-p',
          device_id: 'dev-a',
          lamport: 5,
          timestamp: null,
          deleted: false,
          snapshot: {
            identity_id: 'id-1',
            name: 'GitHub',
            credential_type: 'Password',
            security_level: 'High',
            url: null,
            username: null,
            notes: null,
            tags: [],
            metadata: {},
            is_favorite: false,
            is_active: true,
            data: { credential_type: 'Password', data: { password: 'a' } },
          },
        },
        copies: [
          {
            op_id: 'op-c',
            device_id: 'dev-b',
            lamport: 5,
            timestamp: null,
            deleted: false,
            snapshot: null,
          },
        ],
      },
    ],
  };

// -------------------------------------------------------------------------
  // Failure and exception branch coverage: every async action's catch and failure response must give the user
  // feedback -- errors must not be swallowed silently, and the UI must not be left in a false-success state.
  // -------------------------------------------------------------------------

  /** Opens the sync config form (toggle -> data-scope disclosure -> confirm) and returns the token input */
  const openSyncConfigForm = async () => {
    fireEvent.click(screen.getByTestId('sync-toggle'));
    fireEvent.click(screen.getByTestId('data-scope-confirm'));
    await waitFor(() => {
      expect(screen.getByTestId('sync-token-input')).toBeInTheDocument();
    });
    fireEvent.change(screen.getByTestId('sync-url-input'), {
      target: { value: 'https://s.example.com' },
    });
    fireEvent.change(screen.getByTestId('sync-token-input'), { target: { value: 'fresh-tok' } });
  };

export function setupMocks() {
    beforeEach(() => {
    jest.clearAllMocks();
    // theme survives across cases in the store; reset it per case
    useAppStore.setState({ theme: 'system', featureFlags: { ...DEFAULT_FEATURE_FLAGS } });
    mockGetSettings.mockResolvedValue(emptySettings);
    // The keyring has no token by default (placeholder = 'API token')
    mockTokenPresent.mockResolvedValue({ success: true, data: false });
    // Biometrics are unavailable by default on this system (toggle disabled + unavailable hint)
    mockBiometricStatus.mockResolvedValue({
      success: true,
      data: { available: false, enabled: false, platform: 'linux-polkit' },
    });
    // Travel mode is off by default
    mockGetTravelStatus.mockResolvedValue(inactiveTravel);
    // The Connect listener is off by default, with no token and no identity
    mockConnectStatus.mockResolvedValue({ success: true, data: { running: false, port: null } });
    mockConnectList.mockResolvedValue({ success: true, data: [] });
    mockGetIdentities.mockResolvedValue({ success: true, data: [] });
    // Not joined to E2EE sync by default (the join form is visible and no device list is fetched)
    mockSyncStatus.mockResolvedValue({
      success: true,
      data: { joined: false, corrupted: false, device_id: null, device_name: null },
    });
    // The watermark query returns no data by default (row hidden; cases override it with a concrete snapshot)
    mockSyncStatusReport.mockResolvedValue({ success: true, data: null });
    // The SSH integration section is not enabled by default (the section renders its steady-state badge from data)
    (personaAPI.sshAgentIntegrationStatus as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        enabled: false,
        anomaly: null,
        manualEntry: false,
        configPath: '/home/user/.ssh/config',
        socketPath: '/run/user/1000/persona/ssh-agent.sock',
        identityAgent: null,
        sshVersion: null,
      },
    });
    (personaAPI.sshAgentIntegrationEnable as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        enabled: true,
        anomaly: null,
        manualEntry: false,
        configPath: '/home/user/.ssh/config',
        socketPath: '/run/user/1000/persona/ssh-agent.sock',
        identityAgent: '/run/user/1000/persona/ssh-agent.sock',
        sshVersion: null,
      },
    });
    (personaAPI.sshAgentIntegrationDisable as jest.Mock).mockResolvedValue({
      success: true,
      data: {
        enabled: false,
        anomaly: null,
        manualEntry: false,
        configPath: '/home/user/.ssh/config',
        socketPath: '/run/user/1000/persona/ssh-agent.sock',
        identityAgent: null,
        sshVersion: null,
      },
    });
  });
}

export { mockSetFlags, mockSetLocale, mockSetTrayLocale, mockGetSettings, mockSetSync, mockTokenPresent, mockSetExpiry, mockChangePw, mockBiometricStatus, mockBiometricEnable, mockBiometricDisable, mockGetTravelStatus, mockSetTravelMarked, mockEnterTravel, mockExitTravel, mockReauthVerify, mockSyncStatus, mockSyncJoin, mockSyncLeave, mockSyncList, mockSyncSetRemark, mockSyncAuthorize, mockSyncRevoke, mockSyncNow, mockSyncStatusReport, mockSyncRotate, mockSyncConflictsList, openIdentitiesTab, typeTravel, typeTravelConfirm, mockIdentityHook, travelHook, joinedStatus, twoDevices, conflictedList, openSyncConfigForm };
