import nativeBridge, { VaultResult } from 'libpersona_bridge.so';

/** The shared Rust service stays alive across page recreation in the same process. */
export class PersonaBridge {
  private static opened: boolean = false;

  static version(): string {
    return nativeBridge.version();
  }

  static async unlock(path: string, password: string): Promise<VaultResult> {
    const result = PersonaBridge.opened
      ? await nativeBridge.unlockVault(password)
      : await nativeBridge.openVault(path, password);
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
}
