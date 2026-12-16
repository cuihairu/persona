import nativeBridge, { VaultResult } from 'libpersona_bridge.so';

export interface IdentitySummary {
  id: string;
  name: string;
  identity_type: string | CustomIdentityType;
}

export interface CustomIdentityType {
  Custom: string;
}

export interface CredentialSummary {
  id: string;
  identity_id: string;
  name: string;
  credential_type: string | CustomCredentialType;
  url: string | null;
  username: string | null;
  is_favorite: boolean;
}

export interface CustomCredentialType {
  Custom: string;
}

export interface TotpCode {
  code: string;
  remaining_seconds: number;
  period: number;
  digits: number;
  algorithm: string;
  issuer: string;
  account_name: string;
}

interface CredentialCreated {
  id: string;
}

interface GeneratedPasswords {
  passwords: string[];
}

interface BusinessEnvelope<T> {
  ok: boolean;
  error: string | null;
  data: T;
}

/** The shared Rust service stays alive across page recreation in the same process. */
export class PersonaBridge {
  private static opened: boolean = false;

  static version(): string {
    return nativeBridge.version();
  }

  static async unlock(path: string, password: string): Promise<VaultResult> {
    let result: VaultResult;
    if (PersonaBridge.opened) {
      result = await nativeBridge.unlockVault(password);
    } else {
      result = await nativeBridge.openVault(path, password);
    }
    if (result.success) {
      PersonaBridge.opened = true;
    }
    return result;
  }

  static lock(): Promise<VaultResult> {
    return nativeBridge.lockVault();
  }

  static status(): Promise<VaultResult> {
    return nativeBridge.vaultStatus();
  }

  static biometricEnrollmentBegin(password: string): Promise<string> {
    return nativeBridge.biometricEnrollmentBegin(password);
  }

  static biometricEnrollmentFinish(authTokenHex: string): Promise<string> {
    return nativeBridge.biometricEnrollmentFinish(authTokenHex);
  }

  static biometricUnlockBegin(path: string, nonceHex: string, ciphertextHex: string): Promise<string> {
    return nativeBridge.biometricUnlockBegin(path, nonceHex, ciphertextHex);
  }

  static async biometricUnlockFinish(authTokenHex: string): Promise<VaultResult> {
    const result = JSON.parse(await nativeBridge.biometricUnlockFinish(authTokenHex)) as VaultResult;
    if (result.success) {
      PersonaBridge.opened = true;
    }
    return result;
  }

  static biometricAbort(): Promise<string> {
    return nativeBridge.biometricAbort();
  }

  static biometricDisable(): Promise<string> {
    return nativeBridge.biometricDisable();
  }

  static listIdentities(): Promise<string> {
    return nativeBridge.listIdentities();
  }

  static listCredentials(identityId: string): Promise<string> {
    return nativeBridge.listCredentials(identityId);
  }

  static totpCode(credentialId: string): Promise<string> {
    return nativeBridge.totpCode(credentialId);
  }

  static async identities(): Promise<IdentitySummary[]> {
    return PersonaBridge.unwrap<IdentitySummary[]>(await nativeBridge.listIdentities());
  }

  static async credentials(identityId: string): Promise<CredentialSummary[]> {
    return PersonaBridge.unwrap<CredentialSummary[]>(await nativeBridge.listCredentials(identityId));
  }

  static async currentTotp(credentialId: string): Promise<TotpCode> {
    return PersonaBridge.unwrap<TotpCode>(await nativeBridge.totpCode(credentialId));
  }

  static async createCredential(payload: string): Promise<string> {
    const result = PersonaBridge.unwrap<CredentialCreated>(await nativeBridge.createCredential(payload));
    return result.id;
  }

  static async updateCredential(payload: string): Promise<void> {
    PersonaBridge.unwrap<CredentialSummary>(await nativeBridge.updateCredential(payload));
  }

  static async generatePassword(payload: string): Promise<string[]> {
    const result = PersonaBridge.unwrap<GeneratedPasswords>(await nativeBridge.generatePassword(payload));
    return result.passwords;
  }

  private static unwrap<T>(json: string): T {
    const result = JSON.parse(json) as BusinessEnvelope<T>;
    if (!result.ok) {
      throw new Error(result.error ?? '保险库操作失败');
    }
    return result.data;
  }
}
