export interface VaultResult {
  success: boolean;
  error: string | null;
  unlocked: boolean;
}

export const version: () => string;
export const openVault: (path: string, password: string) => Promise<VaultResult>;
export const unlockVault: (password: string) => Promise<VaultResult>;
export const lockVault: () => Promise<VaultResult>;
export const vaultStatus: () => Promise<VaultResult>;
