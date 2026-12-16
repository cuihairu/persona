export interface VaultResult {
  success: boolean;
  error: string | null;
  unlocked: boolean;
}

export interface IdentitySummary {
  id: string;
  name: string;
  identity_type: string | { Custom: string };
}

export interface CredentialSummary {
  id: string;
  identity_id: string;
  name: string;
  credential_type: string | { Custom: string };
  url: string | null;
  username: string | null;
  is_favorite: boolean;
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

export const version: () => string;
export const openVault: (path: string, password: string) => Promise<VaultResult>;
export const unlockVault: (password: string) => Promise<VaultResult>;
export const lockVault: () => Promise<VaultResult>;
export const vaultStatus: () => Promise<VaultResult>;
/** All biometric cryptography remains native; only challenges and ciphertext cross into ArkTS. */
export const biometricEnrollmentBegin: (password: string) => Promise<string>;
export const biometricEnrollmentFinish: (authTokenHex: string) => Promise<string>;
export const biometricUnlockBegin: (path: string, nonceHex: string, ciphertextHex: string) => Promise<string>;
export const biometricUnlockFinish: (authTokenHex: string) => Promise<string>;
export const biometricAbort: () => Promise<string>;
export const biometricDisable: () => Promise<string>;
/** Resolves to a business JSON envelope; each method runs on an N-API worker. */
export const listIdentities: () => Promise<string>;
export const listCredentials: (identityId: string) => Promise<string>;
export const totpCode: (credentialId: string) => Promise<string>;
/** payload JSON is encrypted by Core; the result contains only the new ID. */
export const createCredential: (payload: string) => Promise<string>;
/** Applies metadata only; password and encrypted credential data are untouched. */
export const updateCredential: (payload: string) => Promise<string>;
/** Password generation runs through Core; result envelope contains generated secrets. */
export const generatePassword: (payload: string) => Promise<string>;
