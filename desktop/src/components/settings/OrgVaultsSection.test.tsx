import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import OrgVaultsSection from './OrgVaultsSection';
import { personaAPI } from '@/utils/api';
import { useAppStore } from '@/stores/appStore';
import type { OrgVaultView } from '@/types';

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

const ok = <T,>(data: T) => ({ success: true, data });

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

const invited: OrgVaultView = {
  id: 'org-team',
  selector: 'org:org-team',
  name: 'Acme Team',
  kind: 'team',
  my_role: 'user',
  my_status: 'invited',
  active: false,
};

beforeEach(() => {
  jest.clearAllMocks();
  useAppStore.setState({ isUnlocked: true });
  api.orgCollections.mockResolvedValue(ok([]));
  api.orgMembers.mockResolvedValue(ok([]));
});

describe('components/settings/OrgVaultsSection', () => {
  it('lists the personal and organization vaults with the active marker', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, family]));
    render(<OrgVaultsSection />);

    await waitFor(() => expect(screen.getByTestId('org-vault-personal')).toBeInTheDocument());
    expect(screen.getByTestId('org-vault-personal')).toHaveTextContent('Personal vault');
    expect(screen.getByTestId('org-vault-org-family')).toHaveTextContent('Family');
    // Only the non-active, confirmed vault offers a switch button.
    expect(screen.getByText('切换到 Family')).toBeInTheDocument();
  });

  it('switches the vault through the backend and re-reads the truth', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, family]));
    api.orgSwitchVault.mockResolvedValue(ok(true));
    render(<OrgVaultsSection />);

    await waitFor(() => expect(screen.getByText('切换到 Family')).toBeInTheDocument());
    // The refresh after the switch reports the new active vault.
    api.orgVaults.mockResolvedValue(ok([{ ...personal, active: false }, { ...family, active: true }]));

    fireEvent.click(screen.getByText('切换到 Family'));
    await waitFor(() => expect(api.orgSwitchVault).toHaveBeenCalledWith('org-family'));
    await waitFor(() => {
      const familyRow = screen.getByTestId('org-vault-org-family');
      expect(familyRow).toHaveTextContent('当前库');
    });
  });

  it('shows the invitation fingerprint before the explicit accept', async () => {
    api.orgVaults.mockResolvedValue(ok([personal, invited]));
    api.orgInvitationPreview.mockResolvedValue(
      ok({
        org_id: 'org-team',
        org_name: 'Acme Team',
        kind: 'team',
        my_role: 'user',
        my_status: 'invited',
        account_id: 'acct-1',
        fingerprint: 'a3f1 09c2 55aa 0011',
      }),
    );
    api.orgAcceptInvite.mockResolvedValue(
      ok({ org_id: 'org-team', org_name: 'Acme Team', my_status: 'accepted' }),
    );
    render(<OrgVaultsSection />);

    await waitFor(() => expect(screen.getByTestId('org-invitations')).toBeInTheDocument());
    fireEvent.click(screen.getByText('确认加入组织'));

    await waitFor(() =>
      expect(screen.getByTestId('org-invitation-card')).toHaveTextContent('a3f1 09c2 55aa 0011'),
    );
    // The accept only fires on the explicit button.
    expect(api.orgAcceptInvite).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText('接受邀请'));
    await waitFor(() =>
      expect(api.orgAcceptInvite).toHaveBeenCalledWith('org-team'),
    );
  });

  it('renders collections read-only with the effective permission', async () => {
    api.orgVaults.mockResolvedValue(ok([
      { ...personal, active: false },
      { ...family, active: true },
    ]));
    api.orgCollections.mockResolvedValue(
      ok([
        { id: 'c1', name: 'Engineering', permission: 'hide_passwords' },
        { id: 'c2', name: 'Ops', permission: 'manage' },
      ]),
    );
    render(<OrgVaultsSection />);

    await waitFor(() => expect(screen.getByText('Engineering')).toBeInTheDocument());
    expect(screen.getByText('可用但不可见密码')).toBeInTheDocument();
    expect(screen.getByText('可管理')).toBeInTheDocument();
    // Read-only notice is shown; no grant-management control exists.
    expect(screen.getByText('集合权限为只读展示，授权由组织管理员管理。')).toBeInTheDocument();
    expect(api.orgCollections).toHaveBeenCalledWith('org-family');
  });

  it('shows the owner/admin member-confirmation form and submits the key', async () => {
    api.orgVaults.mockResolvedValue(ok([
      { ...personal, active: false },
      { ...family, my_role: 'owner', active: true },
    ]));
    api.orgConfirmMember.mockResolvedValue(
      ok({
        org_id: 'org-family',
        org_name: 'Family',
        member_account_id: 'acct-2',
        member_username: 'invitee',
      }),
    );
    render(<OrgVaultsSection />);

    await waitFor(() => expect(screen.getByTestId('org-confirm-member')).toBeInTheDocument());
    const [accountInput, keyInput] = screen.getAllByRole('textbox');
    fireEvent.change(accountInput, { target: { value: 'acct-2' } });
    fireEvent.change(keyInput, { target: { value: 'ab'.repeat(32) } });
    fireEvent.click(screen.getByText('密封并确认成员'));

    await waitFor(() =>
      expect(api.orgConfirmMember).toHaveBeenCalledWith(
        'org-family',
        'acct-2',
        'ab'.repeat(32),
      ),
    );
  });

  it('hides the member-confirmation form for a plain member', async () => {
    api.orgVaults.mockResolvedValue(ok([
      { ...personal, active: false },
      { ...family, my_role: 'user', active: true },
    ]));
    render(<OrgVaultsSection />);
    await waitFor(() => expect(screen.getByTestId('org-members')).toBeInTheDocument());
    expect(screen.queryByTestId('org-confirm-member')).not.toBeInTheDocument();
  });
});
