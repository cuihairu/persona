import { fileIo } from '@kit.CoreFileKit';
import { pasteboard } from '@kit.BasicServicesKit';
import { userAuth } from '@kit.UserAuthenticationKit';
import {
  CredentialSummary,
  CustomCredentialType,
  IdentitySummary,
  PersonaBridge,
  TotpCode
} from '../persona/PersonaBridge';

interface MobilePasswordData {
  password: string;
  email: string | null;
  security_questions: Array<string>;
}

interface MobileCredentialPayload {
  identity_id: string;
  name: string;
  credential_type: string;
  security_level: string;
  username: string | null;
  url: string | null;
  credential_data: MobileCredentialData;
}

interface MobileCredentialData {
  Password: MobilePasswordData;
}

interface BiometricEnvelope {
  version: number;
  nonce: string;
  ciphertext: string;
}

interface BiometricBridgeResult {
  ok: boolean;
  error?: string;
  challenge?: string;
  nonce?: string;
  ciphertext?: string;
}

@Entry
@Component
struct Index {
  @State status: string = '';
  @State masterPassword: string = '';
  @State unlocked: boolean = false;
  @State vaultExists: boolean = false;
  @State busy: boolean = false;
  @State identities: IdentitySummary[] = [];
  @State credentials: CredentialSummary[] = [];
  @State selectedIdentity: IdentitySummary | null = null;
  @State selectedCredential: CredentialSummary | null = null;
  @State editingCredential: boolean = false;
  @State editCredentialName: string = '';
  @State editCredentialUsername: string = '';
  @State editCredentialUrl: string = '';
  @State totp: TotpCode | null = null;
  @State creatingCredential: boolean = false;
  @State entryName: string = '';
  @State entryUsername: string = '';
  @State entryUrl: string = '';
  @State entryPassword: string = '';
  @State generatorOpen: boolean = false;
  @State generatorLength: string = '16';
  @State generatorLowercase: boolean = true;
  @State generatorUppercase: boolean = true;
  @State generatorNumbers: boolean = true;
  @State generatorSymbols: boolean = true;
  @State generatedPassword: string = '';
  @State biometricEnabled: boolean = false;
  @State biometricSetupOpen: boolean = false;
  @State biometricPassword: string = '';
  private dbPath: string = '';
  private timer: number = -1;
  private visible: boolean = false;
  private checking: boolean = false;
  private revision: number = 0;

  aboutToAppear(): void {
    this.dbPath = getContext(this).filesDir + '/persona.db';
    try {
      this.vaultExists = fileIo.accessSync(this.dbPath);
      this.biometricEnabled = fileIo.accessSync(this.biometricPath());
      this.status = `已加载 persona ${PersonaBridge.version()}`;
    } catch {
      this.status = '无法读取原生桥版本';
    }
  }

  onPageShow(): void {
    this.visible = true;
    this.refreshStatus();
    this.timer = setInterval(() => {
      this.refreshStatus();
    }, 1000);
  }

  onPageHide(): void {
    this.visible = false;
    this.revision++;
    this.masterPassword = '';
    this.biometricPassword = '';
    this.unlocked = false;
    this.clearVaultViews();
    if (this.timer !== -1) {
      clearInterval(this.timer);
      this.timer = -1;
    }
  }

  aboutToDisappear(): void {
    this.onPageHide();
  }

  private async refreshStatus(): Promise<void> {
    if (this.busy || this.checking || !this.visible) {
      return;
    }
    const revision = this.revision;
    this.checking = true;
    try {
      const result = await PersonaBridge.status();
      if (this.visible && !this.busy && revision === this.revision) {
        const wasUnlocked = this.unlocked;
        if (this.unlocked && !result.unlocked) {
          this.status = '会话已锁定，请重新解锁';
          this.clearVaultViews();
        }
        this.unlocked = result.unlocked;
        if (!wasUnlocked && result.unlocked && this.identities.length === 0) {
          await this.loadIdentities();
        }
      }
    } catch {
      if (this.visible && revision === this.revision) {
        this.unlocked = false;
        this.clearVaultViews();
        this.status = '无法读取保险库状态';
      }
    } finally {
      this.checking = false;
    }
  }

  private async submit(): Promise<void> {
    if (this.busy) {
      return;
    }
    if (this.masterPassword.length === 0) {
      this.status = '请输入主密码';
      return;
    }
    const password = this.masterPassword;
    this.masterPassword = '';
    this.revision++;
    this.busy = true;
    this.status = '正在打开保险库…';
    try {
      const result = await PersonaBridge.unlock(this.dbPath, password);
      this.vaultExists = this.vaultExists || result.success;
      this.unlocked = this.visible && result.unlocked;
      this.status = result.success ? '已解锁' : `打开保险库失败：${result.error ?? '未知错误'}`;
      if (this.unlocked) {
        await this.loadIdentities();
      }
    } catch {
      this.status = '无法打开保险库';
    } finally {
      this.busy = false;
    }
  }

  private biometricPath(): string {
    return this.dbPath + '.biometric';
  }

  private readBiometricEnvelope(): BiometricEnvelope | null {
    try {
      const envelope = JSON.parse(fileIo.readTextSync(this.biometricPath())) as BiometricEnvelope;
      if (envelope.version !== 1 || envelope.nonce.length !== 24 || envelope.ciphertext.length !== 96) {
        return null;
      }
      return envelope;
    } catch {
      return null;
    }
  }

  private writeBiometricEnvelope(envelope: BiometricEnvelope): void {
    const path = this.biometricPath();
    const temporaryPath = path + '.tmp';
    const file = fileIo.openSync(temporaryPath,
      fileIo.OpenMode.CREATE | fileIo.OpenMode.TRUNC | fileIo.OpenMode.WRITE_ONLY);
    try {
      fileIo.writeSync(file.fd, JSON.stringify(envelope));
    } finally {
      fileIo.closeSync(file);
    }
    fileIo.renameSync(temporaryPath, path);
  }

  private hexToBytes(hex: string): Uint8Array {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }

  private bytesToHex(bytes: Uint8Array): string {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  private authenticateBiometric(challengeHex: string, title: string): Promise<string> {
    return new Promise((resolve: (token: string) => void) => {
      try {
        const authTypes: userAuth.UserAuthType[] = [];
        try {
          userAuth.getAvailableStatus(userAuth.UserAuthType.FACE, userAuth.AuthTrustLevel.ATL3);
          authTypes.push(userAuth.UserAuthType.FACE);
        } catch {}
        try {
          userAuth.getAvailableStatus(userAuth.UserAuthType.FINGERPRINT, userAuth.AuthTrustLevel.ATL3);
          authTypes.push(userAuth.UserAuthType.FINGERPRINT);
        } catch {}
        if (authTypes.length === 0) {
          resolve('');
          return;
        }
        const instance = userAuth.getUserAuthInstance({
          challenge: this.hexToBytes(challengeHex),
          authType: authTypes,
          authTrustLevel: userAuth.AuthTrustLevel.ATL3
        }, { title });
        instance.on('result', {
          onResult: (result: userAuth.UserAuthResult) => {
            if (result.result === userAuth.UserAuthResultCode.SUCCESS && result.token !== undefined) {
              resolve(this.bytesToHex(result.token));
            } else {
              resolve('');
            }
          }
        });
        instance.start();
      } catch {
        resolve('');
      }
    });
  }

  private async enableBiometric(): Promise<void> {
    if (this.busy || this.biometricPassword.length === 0) {
      this.status = '请输入主密码以启用生物识别';
      return;
    }
    const password = this.biometricPassword;
    const revision = this.revision;
    this.biometricPassword = '';
    this.busy = true;
    this.status = '正在验证主密码并准备硬件密钥…';
    try {
      const started = JSON.parse(await PersonaBridge.biometricEnrollmentBegin(password)) as BiometricBridgeResult;
      if (!started.ok || started.challenge === undefined || started.nonce === undefined) {
        throw new Error(started.error ?? '无法准备生物识别密钥');
      }
      if (!this.visible || revision !== this.revision) {
        await PersonaBridge.biometricAbort();
        return;
      }
      const token = await this.authenticateBiometric(started.challenge, '启用 Persona 生物识别解锁');
      if (token.length === 0 || !this.visible || revision !== this.revision) {
        await PersonaBridge.biometricAbort();
        if (this.visible) {
          this.status = '生物识别取消或不可用，请继续使用主密码';
        }
        return;
      }
      const finished = JSON.parse(await PersonaBridge.biometricEnrollmentFinish(token)) as BiometricBridgeResult;
      if (!finished.ok || finished.ciphertext === undefined) {
        throw new Error(finished.error ?? '无法保存硬件包装密钥');
      }
      if (!this.visible || revision !== this.revision) {
        return;
      }
      this.writeBiometricEnvelope({ version: 1, nonce: started.nonce, ciphertext: finished.ciphertext });
      this.biometricEnabled = true;
      this.biometricSetupOpen = false;
      this.status = '已启用 HUKS 保护的生物识别解锁';
    } catch (error) {
      await PersonaBridge.biometricAbort();
      this.status = `启用生物识别失败：${String(error)}；可继续使用主密码`;
    } finally {
      this.busy = false;
    }
  }

  private async unlockWithBiometric(): Promise<void> {
    if (this.busy) {
      return;
    }
    const envelope = this.readBiometricEnvelope();
    if (envelope === null) {
      this.biometricEnabled = false;
      this.status = '生物识别数据不可用，请使用主密码';
      return;
    }
    this.busy = true;
    const revision = this.revision;
    this.status = '正在准备硬件生物识别认证…';
    try {
      const started = JSON.parse(await PersonaBridge.biometricUnlockBegin(
        this.dbPath, envelope.nonce, envelope.ciphertext)) as BiometricBridgeResult;
      if (!started.ok || started.challenge === undefined) {
        throw new Error(started.error ?? '设备不支持生物识别解锁');
      }
      if (!this.visible || revision !== this.revision) {
        await PersonaBridge.biometricAbort();
        return;
      }
      const token = await this.authenticateBiometric(started.challenge, '解锁 Persona 密码箱');
      if (token.length === 0 || !this.visible || revision !== this.revision) {
        await PersonaBridge.biometricAbort();
        if (this.visible) {
          this.status = '生物识别取消或不可用，请使用主密码';
        }
        return;
      }
      const result = await PersonaBridge.biometricUnlockFinish(token);
      if (!this.visible || revision !== this.revision) {
        if (result.success) {
          await PersonaBridge.lock();
        }
        return;
      }
      this.unlocked = this.visible && result.unlocked;
      if (!result.success || !this.unlocked) {
        throw new Error(result.error ?? '硬件认证未能解锁密码箱');
      }
      this.status = '生物识别解锁成功';
      await this.loadIdentities();
    } catch (error) {
      await PersonaBridge.biometricAbort();
      this.status = `生物识别不可用，请使用主密码：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private async disableBiometric(): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    try {
      const result = JSON.parse(await PersonaBridge.biometricDisable()) as BiometricBridgeResult;
      if (!result.ok) {
        throw new Error(result.error ?? '无法删除 HUKS 密钥');
      }
      fileIo.unlinkSync(this.biometricPath());
      this.biometricEnabled = false;
      this.status = '已移除本地生物识别解锁数据，请使用主密码解锁';
    } catch (error) {
      this.status = `移除生物识别数据失败：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private async lock(): Promise<void> {
    if (this.busy) {
      return;
    }
    this.revision++;
    this.busy = true;
    try {
      const result = await PersonaBridge.lock();
      this.unlocked = this.visible && result.unlocked;
      this.clearVaultViews();
      this.status = result.success ? '已锁定' : `锁定失败：${result.error ?? '未知错误'}`;
    } catch {
      this.status = '无法锁定保险库';
    } finally {
      this.busy = false;
    }
  }

  private clearVaultViews(): void {
    this.identities = [];
    this.credentials = [];
    this.selectedIdentity = null;
    this.selectedCredential = null;
    this.editingCredential = false;
    this.editCredentialName = '';
    this.editCredentialUsername = '';
    this.editCredentialUrl = '';
    this.totp = null;
    this.creatingCredential = false;
    this.entryName = '';
    this.entryUsername = '';
    this.entryUrl = '';
    this.entryPassword = '';
    this.generatedPassword = '';
    this.generatorOpen = false;
  }

  private async loadIdentities(): Promise<void> {
    this.busy = true;
    this.status = '正在读取分身…';
    try {
      this.identities = await PersonaBridge.identities();
      this.credentials = [];
      this.selectedIdentity = null;
      this.selectedCredential = null;
      this.totp = null;
      this.status = `已解锁 · ${this.identities.length} 个分身`;
    } catch (error) {
      this.status = `读取分身失败：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private async openIdentity(identity: IdentitySummary): Promise<void> {
    this.busy = true;
    this.status = `正在读取 ${identity.name}…`;
    try {
      this.credentials = await PersonaBridge.credentials(identity.id);
      this.selectedIdentity = identity;
      this.selectedCredential = null;
      this.totp = null;
      this.status = `${identity.name} · ${this.credentials.length} 条凭据`;
    } catch (error) {
      this.status = `读取凭据失败：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private openCredential(credential: CredentialSummary): void {
    this.selectedCredential = credential;
    this.totp = null;
    this.status = `凭据详情 · ${credential.name}`;
  }

  private beginCredentialEdit(): void {
    const credential = this.selectedCredential;
    if (credential === null || this.busy) {
      return;
    }
    this.editCredentialName = credential.name;
    this.editCredentialUsername = credential.username ?? '';
    this.editCredentialUrl = credential.url ?? '';
    this.editingCredential = true;
    this.totp = null;
    this.status = `编辑条目信息 · ${credential.name}`;
  }

  private cancelCredentialEdit(): void {
    if (!this.editingCredential) {
      return;
    }
    this.editingCredential = false;
    this.editCredentialName = '';
    this.editCredentialUsername = '';
    this.editCredentialUrl = '';
    this.status = '已取消编辑，未保存任何更改';
  }

  private async saveCredentialEdit(): Promise<void> {
    const credential = this.selectedCredential;
    const identity = this.selectedIdentity;
    if (credential === null || identity === null || this.busy || !this.unlocked) {
      return;
    }
    if (this.editCredentialName.trim().length === 0) {
      this.status = '条目名称不能为空';
      return;
    }

    const payload = JSON.stringify({
      credential_id: credential.id,
      name: this.editCredentialName.trim(),
      username: this.editCredentialUsername.trim(),
      url: this.editCredentialUrl.trim()
    });
    this.busy = true;
    this.status = '正在保存条目信息…';
    try {
      await PersonaBridge.updateCredential(payload);
      this.editingCredential = false;
      this.editCredentialName = '';
      this.editCredentialUsername = '';
      this.editCredentialUrl = '';
      try {
        this.credentials = await PersonaBridge.credentials(identity.id);
        this.selectedCredential = this.credentials.find((item: CredentialSummary) => item.id === credential.id) ?? null;
        this.status = '条目信息已保存并重新读取';
      } catch (error) {
        this.status = `条目信息已保存，但刷新失败：${String(error)}`;
      }
    } catch (error) {
      this.status = `保存条目信息失败：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private async saveCredential(): Promise<void> {
    const identity = this.selectedIdentity;
    if (identity === null || this.busy) {
      return;
    }
    if (this.entryName.trim().length === 0 || this.entryPassword.length === 0) {
      this.status = '请输入条目名称和密码';
      return;
    }
    const passwordData: MobilePasswordData = {
      password: this.entryPassword,
      email: this.entryUsername.trim().length > 0 ? this.entryUsername.trim() : null,
      security_questions: []
    };
    const credentialData: MobileCredentialData = { Password: passwordData };
    const credentialPayload: MobileCredentialPayload = {
      identity_id: identity.id,
      name: this.entryName.trim(),
      credential_type: 'Password',
      security_level: 'High',
      username: this.entryUsername.trim().length > 0 ? this.entryUsername.trim() : null,
      url: this.entryUrl.trim().length > 0 ? this.entryUrl.trim() : null,
      credential_data: credentialData
    };
    const payload = JSON.stringify(credentialPayload);
    this.entryPassword = '';
    this.busy = true;
    this.status = '正在加密并保存凭据…';
    try {
      const credentialId = await PersonaBridge.createCredential(payload);
      this.creatingCredential = false;
      this.entryName = '';
      this.entryUsername = '';
      this.entryUrl = '';
      this.credentials = await PersonaBridge.credentials(identity.id);
      this.status = `已保存凭据 ${credentialId}`;
    } catch (error) {
      this.status = `保存失败：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private async refreshTotp(): Promise<void> {
    const credential = this.selectedCredential;
    if (credential === null || this.busy || !this.unlocked) {
      return;
    }
    this.busy = true;
    this.totp = null;
    try {
      this.totp = await PersonaBridge.currentTotp(credential.id);
      this.status = `验证码剩余 ${this.totp.remaining_seconds} 秒`;
    } catch (error) {
      this.status = `验证码不可用：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private async generatePassword(): Promise<void> {
    if (this.busy) return;
    const length = Number.parseInt(this.generatorLength, 10);
    if (!Number.isFinite(length) || length < 4 || length > 256) {
      this.status = '密码长度需在 4 到 256 之间';
      this.generatedPassword = '';
      return;
    }
    if (!this.generatorLowercase && !this.generatorUppercase && !this.generatorNumbers && !this.generatorSymbols) {
      this.status = '至少选择一种字符';
      this.generatedPassword = '';
      return;
    }
    this.busy = true;
    this.generatedPassword = '';
    this.status = '正在生成密码…';
    try {
      const passwords = await PersonaBridge.generatePassword(JSON.stringify({
        length,
        include_lowercase: this.generatorLowercase,
        include_uppercase: this.generatorUppercase,
        include_numbers: this.generatorNumbers,
        include_symbols: this.generatorSymbols,
        pronounceable: false,
        count: 1
      }));
      this.generatedPassword = passwords[0] ?? '';
      this.status = this.generatedPassword.length > 0 ? '密码已生成' : '密码生成失败';
    } catch (error) {
      this.status = `密码生成失败：${String(error)}`;
    } finally {
      this.busy = false;
    }
  }

  private async copyGeneratedPassword(): Promise<void> {
    if (this.generatedPassword.length === 0 || this.busy) return;
    this.busy = true;
    try {
      const board = pasteboard.getSystemPasteboard();
      await board.setData(pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, this.generatedPassword));
      this.status = '密码已复制';
    } catch {
      this.status = '复制失败';
    } finally {
      this.busy = false;
    }
  }

  private credentialTypeLabel(value: string | CustomCredentialType): string {
    if (typeof value === 'string') {
      return value;
    }
    return value.Custom;
  }

  build() {
    Column({ space: 16 }) {
      Text(this.status).fontSize(16).width('100%')
      if (this.unlocked) {
        Row({ space: 8 }) {
          Text('Persona').fontSize(22).fontWeight(FontWeight.Medium).layoutWeight(1)
          Button(this.generatorOpen ? '关闭生成器' : '密码生成器').enabled(!this.busy).onClick(() => {
            this.generatorOpen = !this.generatorOpen;
            this.generatedPassword = '';
          })
          Button('刷新').enabled(!this.busy).onClick(() => {
            this.loadIdentities();
          })
          Button('锁定').enabled(!this.busy).onClick(() => {
            this.lock();
          })
        }.width('100%')

        Row({ space: 8 }) {
          if (this.biometricEnabled) {
            Button('关闭生物识别解锁').enabled(!this.busy).onClick(() => {
              this.disableBiometric();
            })
          } else {
            Button(this.biometricSetupOpen ? '取消设置生物识别' : '设置生物识别解锁')
              .enabled(!this.busy)
              .onClick(() => {
                this.biometricSetupOpen = !this.biometricSetupOpen;
                this.biometricPassword = '';
              })
          }
        }.width('100%')
        if (this.biometricSetupOpen && !this.biometricEnabled) {
          TextInput({ text: this.biometricPassword, placeholder: '再次输入主密码验证' })
            .type(InputType.Password)
            .enabled(!this.busy)
            .onChange((value: string) => { this.biometricPassword = value; })
          Button('验证并启用').width('100%').enabled(!this.busy).onClick(() => {
            this.enableBiometric();
          })
        }

        if (this.generatorOpen) {
          Text('密码生成器').fontSize(18).fontWeight(FontWeight.Medium).width('100%')
          TextInput({ text: this.generatorLength, placeholder: '长度（4–256）' })
            .type(InputType.Number)
            .enabled(!this.busy)
            .onChange((value: string) => { this.generatorLength = value; this.generatedPassword = ''; })
          Row({ space: 6 }) {
            Button(this.generatorLowercase ? '小写 ✓' : '小写').enabled(!this.busy).onClick(() => { this.generatorLowercase = !this.generatorLowercase; this.generatedPassword = ''; })
            Button(this.generatorUppercase ? '大写 ✓' : '大写').enabled(!this.busy).onClick(() => { this.generatorUppercase = !this.generatorUppercase; this.generatedPassword = ''; })
            Button(this.generatorNumbers ? '数字 ✓' : '数字').enabled(!this.busy).onClick(() => { this.generatorNumbers = !this.generatorNumbers; this.generatedPassword = ''; })
            Button(this.generatorSymbols ? '符号 ✓' : '符号').enabled(!this.busy).onClick(() => { this.generatorSymbols = !this.generatorSymbols; this.generatedPassword = ''; })
          }.width('100%')
          Button('生成').width('100%').enabled(!this.busy).onClick(() => { this.generatePassword(); })
          if (this.generatedPassword.length > 0) {
            Text(this.generatedPassword).fontSize(18).fontWeight(FontWeight.Medium).width('100%')
            Button('复制密码').width('100%').enabled(!this.busy).onClick(() => { this.copyGeneratedPassword(); })
            Button('清除').width('100%').enabled(!this.busy).onClick(() => { this.generatedPassword = ''; })
          }
        }

        if (this.selectedCredential !== null) {
          Button('返回凭据列表').width('100%').enabled(!this.busy).onClick(() => {
            this.cancelCredentialEdit();
            this.selectedCredential = null;
            this.totp = null;
          })
          if (this.editingCredential) {
            Text('编辑条目信息').fontSize(20).fontWeight(FontWeight.Medium)
            TextInput({ text: this.editCredentialName, placeholder: '条目名称' })
              .enabled(!this.busy)
              .onChange((value: string) => { this.editCredentialName = value; })
            TextInput({ text: this.editCredentialUsername, placeholder: '用户名或邮箱' })
              .enabled(!this.busy)
              .onChange((value: string) => { this.editCredentialUsername = value; })
            TextInput({ text: this.editCredentialUrl, placeholder: '网址（可选）' })
              .enabled(!this.busy)
              .onChange((value: string) => { this.editCredentialUrl = value; })
            Button('保存更改').width('100%').enabled(!this.busy).onClick(() => {
              this.saveCredentialEdit();
            })
            Button('取消').width('100%').enabled(!this.busy).onClick(() => {
              this.cancelCredentialEdit();
            })
          } else {
            Text(this.selectedCredential.name).fontSize(20).fontWeight(FontWeight.Medium)
            Text(`类型：${this.credentialTypeLabel(this.selectedCredential.credential_type)}`)
            if (this.selectedCredential.username !== null) {
              Text(`用户名：${this.selectedCredential.username}`)
            }
            if (this.selectedCredential.url !== null) {
              Text(`网址：${this.selectedCredential.url}`)
            }
            Button('编辑条目信息').width('100%').enabled(!this.busy).onClick(() => {
              this.beginCredentialEdit();
            })
            if (this.credentialTypeLabel(this.selectedCredential.credential_type) === 'TwoFactor') {
              Button('生成验证码').width('100%').enabled(!this.busy).onClick(() => {
                this.refreshTotp();
              })
              if (this.totp !== null) {
                Text(this.totp.code).fontSize(32).fontWeight(FontWeight.Bold)
                Text(`${this.totp.issuer} · ${this.totp.account_name}`)
                Text(`剩余 ${this.totp.remaining_seconds} 秒 · ${this.totp.digits} 位`)
              }
            }
          }
        } else if (this.selectedIdentity !== null) {
          Button('返回分身列表').width('100%').enabled(!this.busy).onClick(() => {
            this.selectedIdentity = null;
            this.credentials = [];
          })
          Text(this.selectedIdentity.name).fontSize(20).fontWeight(FontWeight.Medium)
          Button(this.creatingCredential ? '取消新增' : '新增登录')
            .width('100%')
            .enabled(!this.busy)
            .onClick(() => {
              this.creatingCredential = !this.creatingCredential;
              this.entryPassword = '';
              this.status = this.creatingCredential ? '新建登录凭据' : `${this.selectedIdentity?.name ?? ''} 的凭据`;
            })
          if (this.creatingCredential) {
            TextInput({ text: this.entryName, placeholder: '条目名称' })
              .enabled(!this.busy)
              .onChange((value: string) => { this.entryName = value; })
            TextInput({ text: this.entryUsername, placeholder: '用户名或邮箱' })
              .enabled(!this.busy)
              .onChange((value: string) => { this.entryUsername = value; })
            TextInput({ text: this.entryUrl, placeholder: '网址（可选）' })
              .enabled(!this.busy)
              .onChange((value: string) => { this.entryUrl = value; })
            TextInput({ text: this.entryPassword, placeholder: '密码' })
              .type(InputType.Password)
              .enabled(!this.busy)
              .onChange((value: string) => { this.entryPassword = value; })
            Button('加密保存').width('100%').enabled(!this.busy).onClick(() => {
              this.saveCredential();
            })
          }
          if (this.credentials.length === 0) {
            Text('此分身暂无凭据。').fontColor(Color.Gray)
          }
          Scroll() {
            Column({ space: 8 }) {
              ForEach(this.credentials, (credential: CredentialSummary) => {
                Button(`${credential.name} · ${this.credentialTypeLabel(credential.credential_type)}`)
                  .width('100%')
                  .enabled(!this.busy)
                  .onClick(() => {
                    this.openCredential(credential);
                  })
              }, (credential: CredentialSummary) => credential.id)
            }.width('100%')
          }.layoutWeight(1)
        } else {
          Text('选择分身').fontSize(20).fontWeight(FontWeight.Medium)
          if (this.identities.length === 0) {
            Text('点“刷新”读取保险库中的分身与凭据。').fontColor(Color.Gray)
          }
          Scroll() {
            Column({ space: 8 }) {
              ForEach(this.identities, (identity: IdentitySummary) => {
                Button(`${identity.name} · ${typeof identity.identity_type === 'string' ? identity.identity_type : identity.identity_type.Custom}`)
                  .width('100%')
                  .enabled(!this.busy)
                  .onClick(() => {
                    this.openIdentity(identity);
                  })
              }, (identity: IdentitySummary) => identity.id)
            }.width('100%')
          }.layoutWeight(1)
        }
      } else {
        TextInput({ text: this.masterPassword, placeholder: '主密码' })
          .type(InputType.Password)
          .enabled(!this.busy)
          .onChange((value: string) => {
            this.masterPassword = value;
          })
        Button(this.vaultExists ? '解锁' : '创建保险库')
          .width('100%')
          .enabled(!this.busy)
          .onClick(() => {
            this.submit();
          })
        if (this.vaultExists && this.biometricEnabled) {
          Button('生物识别解锁')
            .width('100%')
            .enabled(!this.busy)
            .onClick(() => {
              this.unlockWithBiometric();
            })
        }
      }
    }
    .width('100%')
    .height('100%')
    .padding(24)
  }
}
