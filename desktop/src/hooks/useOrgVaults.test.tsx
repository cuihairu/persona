import { renderHook, act, waitFor } from '@testing-library/react';
import { useOrgVaults } from './useOrgVaults';
import { personaAPI } from '@/utils/api';
import type { ApiResponse, OrgCollectionView, OrgVaultView } from '@/types';

jest.mock('@/utils/api', () => ({
  personaAPI: {
    orgVaults: jest.fn(),
    orgSwitchVault: jest.fn(),
    orgCollections: jest.fn(),
    orgMembers: jest.fn(),
    orgInvitationPreview: jest.fn(),
    orgAcceptInvite: jest.fn(),
    orgConfirmMember: jest.fn(),
  },
}));

const api = personaAPI as jest.Mocked<typeof personaAPI>;

const personal: OrgVaultView = {
  id: 'personal',
  selector: 'personal',
  name: 'Personal vault',
  kind: 'personal',
  my_role: '',
  my_status: 'confirmed',
  active: true,
};

const family: OrgVaultView = {
  id: 'org-family',
  selector: 'org:org-family',
  name: 'Family',
  kind: 'family',
  my_role: 'user',
  my_status: 'confirmed',
  active: false,
};

const ok = <T,>(data: T) => ({ success: true, data });
const fail = (error: string) => ({ success: false, error });

/** A promise that resolves only when `resolve` is called (manual scheduling for the stale-response cases). */
const deferred = <T,>() => {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
};

describe('hooks/useOrgVaults', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('loads vaults on mount and marks the active vault', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, { ...family }]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(result.current.vaults).toHaveLength(2));
    expect(result.current.activeVault?.id).toBe('personal');
    expect(api.orgVaults).toHaveBeenCalledTimes(1);
  });

  it('does nothing while disabled and clears state', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, { ...family }]));
    const { result, rerender } = renderHook(({ enabled }) => useOrgVaults(enabled), {
      initialProps: { enabled: true },
    });
    await waitFor(() => expect(result.current.vaults).toHaveLength(2));
    rerender({ enabled: false });
    await waitFor(() => expect(result.current.vaults).toHaveLength(0));
    const calls = api.orgVaults.mock.calls.length;
    rerender({ enabled: false });
    expect(api.orgVaults).toHaveBeenCalledTimes(calls);
  });

  it('switches the vault and re-reads the stored truth (no optimistic flip)', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, { ...family }]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(result.current.activeVault?.id).toBe('personal'));

    // The second refresh (triggered by the switch) reports the new active vault.
    api.orgSwitchVault.mockResolvedValue(ok(true));
    api.orgVaults.mockResolvedValue(
      ok([{ ...personal, active: false }, { ...family, active: true }]),
    );

    let switched: boolean | undefined;
    await act(async () => {
      switched = await result.current.switchVault('org-family');
    });
    expect(switched).toBe(true);
    await waitFor(() => expect(result.current.activeVault?.id).toBe('org-family'));
    expect(api.orgSwitchVault).toHaveBeenCalledWith('org-family');
    expect(api.orgVaults).toHaveBeenCalledTimes(2);
  });

  it('drops a stale switch response when a newer switch won (sequence guard)', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, { ...family }]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(result.current.vaults).toHaveLength(2));

    const slow = deferred<ReturnType<typeof ok<boolean>>>();
    api.orgSwitchVault.mockImplementationOnce(() => slow.promise);
    // The newer switch wins immediately.
    api.orgSwitchVault.mockResolvedValueOnce(ok(true));

    let slowResult: boolean | undefined;
    await act(async () => {
      // Kick off the slow switch, then a newer one before the slow resolves.
      const p1 = result.current.switchVault('org-family');
      const p2 = result.current.switchVault('personal');
      slow.resolve(ok(true));
      slowResult = await p1;
      await p2;
    });
    // The superseded switch reports false and does not clobber the newer state.
    expect(slowResult).toBe(false);
  });

  it('reports a switch failure without refreshing', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, { ...family }]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(result.current.vaults).toHaveLength(2));
    const calls = api.orgVaults.mock.calls.length;

    api.orgSwitchVault.mockResolvedValue(fail('org_not_a_member: org-x is not in your organizations'));
    let switched: boolean | undefined;
    await act(async () => {
      switched = await result.current.switchVault('org-x');
    });
    expect(switched).toBe(false);
    expect(result.current.error).toContain('org_not_a_member');
    expect(api.orgVaults).toHaveBeenCalledTimes(calls);
  });

  it('prepares the invitation ceremony and clears the card', async () => {
    api.orgVaults.mockResolvedValue(ok([personal]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(api.orgVaults).toHaveBeenCalled());

    const preview = {
      org_id: 'org-family',
      org_name: 'Family',
      kind: 'family',
      my_role: 'user',
      my_status: 'invited',
      account_id: 'acct-1',
      fingerprint: 'a3f1 09c2',
    };
    api.orgInvitationPreview.mockResolvedValue(ok(preview));
    let prepared: unknown;
    await act(async () => {
      prepared = await result.current.prepareInvitation('org-family');
    });
    expect(prepared).toEqual(preview);
    expect(result.current.invitation?.fingerprint).toBe('a3f1 09c2');

    act(() => result.current.clearInvitation());
    expect(result.current.invitation).toBeNull();
  });

  it('refuses the ceremony when the anchor is missing (fail closed)', async () => {
    api.orgVaults.mockResolvedValue(ok([personal]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(api.orgVaults).toHaveBeenCalled());

    api.orgInvitationPreview.mockResolvedValue(
      fail('org_no_account_key: the account public key is not initialized on this device'),
    );
    let prepared: unknown;
    await act(async () => {
      prepared = await result.current.prepareInvitation('org-family');
    });
    expect(prepared).toBeNull();
    expect(result.current.invitation).toBeNull();
    expect(result.current.error).toContain('org_no_account_key');
  });

  it('accepts the invitation and refreshes the vault list', async () => {
    api.orgVaults.mockResolvedValue(ok([personal]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(api.orgVaults).toHaveBeenCalled());

    api.orgAcceptInvite.mockResolvedValue(
      ok({ org_id: 'org-family', org_name: 'Family', my_status: 'accepted' }),
    );
    let outcome: unknown;
    await act(async () => {
      outcome = await result.current.acceptInvitation('org-family');
    });
    expect(outcome).toEqual({ org_id: 'org-family', org_name: 'Family', my_status: 'accepted' });
    expect(api.orgVaults.mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it('loads collections read-only and drops stale responses', async () => {
    api.orgVaults.mockResolvedValue(ok([personal]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(api.orgVaults).toHaveBeenCalled());

    const slow = deferred<ApiResponse<OrgCollectionView[]>>();
    api.orgCollections.mockImplementationOnce(() => slow.promise);
    api.orgCollections.mockResolvedValueOnce(ok([{ id: 'c2', name: 'Team', permission: 'manage' }]));

    let staleRows: OrgCollectionView[] | undefined;
    await act(async () => {
      const p1 = result.current.loadCollections('org-a');
      const p2 = result.current.loadCollections('org-b');
      slow.resolve(ok([{ id: 'c1', name: 'Stale', permission: 'read_only' }]));
      staleRows = await p1;
      await p2;
    });
    expect(staleRows).toEqual([]);
    expect(result.current.collections).toEqual([{ id: 'c2', name: 'Team', permission: 'manage' }]);
  });

  it('confirms a member as owner and reports backend refusals', async () => {
    api.orgVaults.mockResolvedValue(ok([personal]));
    const { result } = renderHook(() => useOrgVaults(true));
    await waitFor(() => expect(api.orgVaults).toHaveBeenCalled());

    api.orgConfirmMember.mockResolvedValue(
      ok({
        org_id: 'org-family',
        org_name: 'Family',
        member_account_id: 'acct-2',
        member_username: 'invitee',
      }),
    );
    let outcome: unknown;
    await act(async () => {
      outcome = await result.current.confirmMember('org-family', 'acct-2', 'ab'.repeat(32));
    });
    expect(outcome).not.toBeNull();
    expect(api.orgConfirmMember).toHaveBeenCalledWith('org-family', 'acct-2', 'ab'.repeat(32));

    api.orgConfirmMember.mockResolvedValue(fail('org_member_not_accepted: invitee has status invited'));
    let refused: unknown;
    await act(async () => {
      refused = await result.current.confirmMember('org-family', 'acct-2', 'ab'.repeat(32));
    });
    expect(refused).toBeNull();
    expect(result.current.error).toContain('org_member_not_accepted');
  });
});
