import { setupMocks, openIdentitiesTab } from './shared';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import SettingsModal from '../SettingsModal';
import { usePersonaService } from '@/hooks/usePersonaService';

describe('SettingsModal identities', () => {
  setupMocks();

  it('shows empty state when no identities', async () => {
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
    openIdentitiesTab();
    expect(screen.getByText('还没有身份。')).toBeInTheDocument();
  });

  it('edits and saves identity', async () => {
    const updateIdentity = jest.fn().mockResolvedValue({ id: '1' });
    const identity = {
      id: '1',
      name: 'Old',
      identity_type: 'Personal',
      description: '',
      email: '',
      phone: '',
      tags: ['a', 'b'],
      created_at: '2023-01-01T00:00:00Z',
      updated_at: '2023-01-01T00:00:00Z',
      is_active: true,
    } as any;

    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [identity],
      currentIdentity: identity,
      updateIdentity,
      deleteIdentity: jest.fn(),
      isLoading: false,
    });

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    openIdentitiesTab();

    fireEvent.click(screen.getByTitle('编辑'));

    const inputs = () => document.querySelectorAll('input.input');
    // order: name, email, phone, tags
    fireEvent.change(inputs()[0], { target: { value: ' New Name ' } });
    fireEvent.change(inputs()[3], { target: { value: 'a, b, c, c' } });

    fireEvent.click(screen.getByText('保存'));

    await act(async () => {});

    expect(updateIdentity).toHaveBeenCalledWith(
      expect.objectContaining({
        id: '1',
        name: 'New Name',
        tags: expect.arrayContaining(['a', 'b', 'c']),
      }),
    );
  });

  it('deletes identity after confirm', async () => {
    const deleteIdentity = jest.fn().mockResolvedValue(true);
    const identity = { id: '1', name: 'ToDelete', identity_type: 'Personal', tags: [] } as any;

    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [identity],
      currentIdentity: null,
      updateIdentity: jest.fn(),
      deleteIdentity,
      isLoading: false,
    });

    const confirmSpy = jest.spyOn(window, 'confirm').mockReturnValue(true);

    // On mount the four panes start their first async fetch: async act flushes the setState of the already-resolved
    // promises, otherwise the update lands outside act and logs a "not wrapped in act" warning
    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    openIdentitiesTab();
    fireEvent.click(screen.getByTitle('删除'));

    await act(async () => {});

    expect(deleteIdentity).toHaveBeenCalledWith('1');
    confirmSpy.mockRestore();
  });

  it('edits every identity draft field and saves the merged changes', async () => {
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
    const updateIdentity = jest.fn().mockResolvedValue(true);
    (usePersonaService as jest.Mock).mockReturnValue({
      identities: [identity],
      currentIdentity: null,
      updateIdentity,
      deleteIdentity: jest.fn(),
      isLoading: false,
      lockService: jest.fn(),
      loadIdentities: jest.fn().mockResolvedValue(undefined),
    });

    await act(async () => {
      render(<SettingsModal isOpen={true} onClose={() => {}} />);
    });
    openIdentitiesTab();
    fireEvent.click(screen.getByTitle('编辑'));

    // Type dropdown (1536): both the name input and the dropdown may show Work, so take the select inside it
    const typeSelect = screen
      .getAllByDisplayValue('Work')
      .find((el) => el.tagName === 'SELECT') as HTMLSelectElement;
    fireEvent.change(typeSelect, { target: { value: 'Personal' } });
    // Email/phone/description inputs (1554/1562/1573)
    const field = (label: string) =>
      screen.getByText(label, { selector: 'label' }).parentElement as HTMLElement;
    fireEvent.change(field('邮箱').querySelector('input') as HTMLInputElement, {
      target: { value: 'work@example.com' },
    });
    fireEvent.change(field('电话').querySelector('input') as HTMLInputElement, {
      target: { value: '13800000000' },
    });
    fireEvent.change(field('描述').querySelector('textarea') as HTMLTextAreaElement, {
      target: { value: '主要工作身份' },
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: '保存' }));
    });
    await waitFor(() => {
      expect(updateIdentity).toHaveBeenCalledWith(
        expect.objectContaining({
          identity_type: 'Personal',
          email: 'work@example.com',
          phone: '13800000000',
          description: '主要工作身份',
        }),
      );
    });
  });
});
