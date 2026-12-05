import { setupMocks, mockInvoke } from './shared';
import { personaAPI } from '../api';

describe('api account', () => {
  setupMocks();

  it('account methods map to tauri invokes (M2 scaffold)', async () => {
    const acct = 'acct-1';

    await personaAPI.accountRegister({ username: 'u' });
    expect(mockInvoke).toHaveBeenCalledWith('account_register', {
      request: { username: 'u' },
    });

    await personaAPI.accountPasskeyCreateOptions(acct, {
      rp_id: 'example.com',
      user_handle: 'uh',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_passkey_create_options', {
      account_id: acct,
      request: { rp_id: 'example.com', user_handle: 'uh' },
    });

    await personaAPI.accountPasskeyRegister(acct, {
      attestation_response: { credentialId: 'cid', attestationObject: 'YXR0' },
      client_data_json: 'cdj',
      origin: 'https://example.com',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_passkey_register', {
      account_id: acct,
      request: {
        attestation_response: { credentialId: 'cid', attestationObject: 'YXR0' },
        client_data_json: 'cdj',
        origin: 'https://example.com',
      },
    });

    // First step of the login ceremony: exchange the credential id for a server challenge
    await personaAPI.accountPasskeyLoginOptions(acct, { credential_id: 'cid' });
    expect(mockInvoke).toHaveBeenCalledWith('account_passkey_login_options', {
      account_id: acct,
      request: { credential_id: 'cid' },
    });

    await personaAPI.accountSrpRegister(acct, { device_name: 'laptop', salt: 'c2FsdA', verifier: 'dmVy' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_register', {
      account_id: acct,
      request: { device_name: 'laptop', salt: 'c2FsdA', verifier: 'dmVy' },
    });

    await personaAPI.accountSrpChallenge(acct, { device_name: 'laptop', client_public: 'cHVi' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_challenge', {
      account_id: acct,
      request: { device_name: 'laptop', client_public: 'cHVi' },
    });

    await personaAPI.accountSrpVerify(acct, { session_id: 's1', client_proof: 'cHJvb2Y' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_verify', {
      account_id: acct,
      request: { session_id: 's1', client_proof: 'cHJvb2Y' },
    });

    // Wizard style: the passphrase goes in, no wire values come out (the salt/verifier/M1 derivation all happens in core)
    await personaAPI.accountSrpRegisterWithPassword(acct, {
      device_name: 'laptop',
      password: 'pw',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_register_with_password', {
      account_id: acct,
      request: { device_name: 'laptop', password: 'pw' },
    });

    await personaAPI.accountSrpLogin(acct, { device_name: 'laptop', password: 'pw' });
    expect(mockInvoke).toHaveBeenCalledWith('account_srp_login', {
      account_id: acct,
      request: { device_name: 'laptop', password: 'pw' },
    });

    await personaAPI.accountExchangeSession(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_exchange_session', {
      account_id: acct,
    });

    await personaAPI.accountSignOut(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_sign_out', {
      account_id: acct,
    });

    await personaAPI.accountSetBinding({
      account_id: acct,
      username: acct,
      device_name: 'laptop',
    });
    expect(mockInvoke).toHaveBeenCalledWith('set_account_binding', {
      binding: { account_id: acct, username: acct, device_name: 'laptop' },
    });

    await personaAPI.accountSetBinding(null);
    expect(mockInvoke).toHaveBeenCalledWith('set_account_binding', {
      binding: null,
    });

    await personaAPI.accountGenerateRecoveryCodes(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_generate_recovery_codes', {
      account_id: acct,
    });

    await personaAPI.accountVerifyRecoveryCode(acct, { code: 'XXXX-XXXX' });
    expect(mockInvoke).toHaveBeenCalledWith('account_verify_recovery_code', {
      account_id: acct,
      request: { code: 'XXXX-XXXX' },
    });

    await personaAPI.accountAuthorizeDevice(acct, {
      device_id: 'd1',
      public_key: 'cHVi',
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_authorize_device', {
      account_id: acct,
      request: { device_id: 'd1', public_key: 'cHVi' },
    });

    await personaAPI.accountListDevices(acct);
    expect(mockInvoke).toHaveBeenCalledWith('account_list_devices', {
      account_id: acct,
    });

    await personaAPI.accountRevokeDevice(acct, 'd1');
    expect(mockInvoke).toHaveBeenCalledWith('account_revoke_device', {
      account_id: acct,
      device_id: 'd1',
    });

    // The two shapes of session evidence: the SRP 15-minute token / a passkey assertion (exactly one)
    await personaAPI.accountCreateSession(acct, { srp_token: 'tok15m' });
    expect(mockInvoke).toHaveBeenCalledWith('account_create_session', {
      account_id: acct,
      request: { srp_token: 'tok15m' },
    });

    await personaAPI.accountCreateSession(acct, {
      passkey_assertion: {
        credential_id: 'cid',
        client_data_json: 'cdj',
        origin: 'https://example.com',
        authenticator_data: 'YXV0aERhdGE',
        signature: 'c2ln',
      },
    });
    expect(mockInvoke).toHaveBeenCalledWith('account_create_session', {
      account_id: acct,
      request: {
        passkey_assertion: {
          credential_id: 'cid',
          client_data_json: 'cdj',
          origin: 'https://example.com',
          authenticator_data: 'YXV0aERhdGE',
          signature: 'c2ln',
        },
      },
    });

    await personaAPI.accountRevokeSession(acct, 'tok24h');
    expect(mockInvoke).toHaveBeenCalledWith('account_revoke_session', {
      account_id: acct,
      session_token: 'tok24h',
    });
  });
});
