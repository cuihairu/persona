import { setupMocks, mockInvoke } from './shared';
import { personaAPI } from '../api';

describe('api wallet', () => {
  setupMocks();

  it('walletList calls wallet_list with and without identity_id', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: { wallets: [] } });

    await personaAPI.walletList();
    expect(mockInvoke).toHaveBeenCalledWith('wallet_list');

    await personaAPI.walletList('id-1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_list', { identity_id: 'id-1' });
  });

  it('walletImport forwards wif import payloads unchanged', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: { id: 'wallet-1' } });

    await personaAPI.walletImport('id-1', {
      name: 'BTC WIF',
      network: 'Bitcoin',
      import_type: 'wif',
      data: 'L4xVnV1x...',
      password: 'password123',
    });

    expect(mockInvoke).toHaveBeenCalledWith('wallet_import', {
      identity_id: 'id-1',
      request: {
        name: 'BTC WIF',
        network: 'Bitcoin',
        import_type: 'wif',
        data: 'L4xVnV1x...',
        password: 'password123',
      },
    });
  });

  it('walletExport forwards wif export payloads unchanged', async () => {
    mockInvoke.mockResolvedValue({ success: true, data: 'L4xVnV1x...' });

    await personaAPI.walletExport({
      wallet_id: 'wallet-1',
      format: 'wif',
      include_private: false,
      password: 'password123',
    });

    expect(mockInvoke).toHaveBeenCalledWith('wallet_export', {
      request: {
        wallet_id: 'wallet-1',
        format: 'wif',
        include_private: false,
        password: 'password123',
      },
    });
  });

  it('wallet address and lifecycle methods', async () => {
    await personaAPI.walletListAddresses('w1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_list_addresses', { wallet_id: 'w1' });

    await personaAPI.walletGenerate('i1', { name: 'g', network: 'Ethereum', wallet_type: 'hd' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_generate', {
      identity_id: 'i1',
      request: { name: 'g', network: 'Ethereum', wallet_type: 'hd' },
    });

    await personaAPI.walletAddAddress('w1', 'wallet-pass');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_add_address', { wallet_id: 'w1', password: 'wallet-pass' });

    await personaAPI.walletDelete('w1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_delete', { wallet_id: 'w1' });

    await personaAPI.walletExport({ wallet_id: 'w1', format: 'json', include_private: false } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_export', {
      request: { wallet_id: 'w1', format: 'json', include_private: false },
    });
  });

  it('wallet transaction and approval methods', async () => {
    await personaAPI.walletCreateTransaction({ wallet_id: 'w1' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_create_transaction', {
      request: { wallet_id: 'w1' },
    });

    await personaAPI.walletPendingTransactions('w1');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_pending_transactions', { wallet_id: 'w1' });

    await personaAPI.walletSignTransaction({ transaction_id: 't1' } as any);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_sign_transaction', {
      request: { transaction_id: 't1' },
    });

    await personaAPI.sshApprovalRespond('r1', true);
    expect(mockInvoke).toHaveBeenCalledWith('ssh_approval_respond', {
      request: { request_id: 'r1', allow: true },
    });

    await personaAPI.passkeyApprovalRespond('r1', false);
    expect(mockInvoke).toHaveBeenCalledWith('passkey_approval_respond', {
      request: { request_id: 'r1', allow: false },
    });
  });

  it('wallet mnemonic and item-password methods map to tauri invokes', async () => {
    await personaAPI.walletValidateMnemonic('abandon ability');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_validate_mnemonic', { phrase: 'abandon ability' });

    await personaAPI.walletGenerateMnemonic(24);
    expect(mockInvoke).toHaveBeenCalledWith('wallet_generate_mnemonic', { word_count: 24 });

    await personaAPI.walletSetItemPassword('c1', 'pw', 'hint');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_set_item_password', {
      credential_id: 'c1',
      password: 'pw',
      hint: 'hint',
    });

    await personaAPI.walletClearItemPassword('c1', 'pw');
    expect(mockInvoke).toHaveBeenCalledWith('wallet_clear_item_password', {
      credential_id: 'c1',
      item_password: 'pw',
    });
  });
});
