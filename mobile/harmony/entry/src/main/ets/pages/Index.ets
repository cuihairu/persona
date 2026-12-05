import { fileIo } from '@kit.CoreFileKit';
import { PersonaBridge } from '../persona/PersonaBridge';

@Entry
@Component
struct Index {
  @State status: string = '';
  @State masterPassword: string = '';
  @State unlocked: boolean = false;
  @State vaultExists: boolean = false;
  @State busy: boolean = false;
  private dbPath: string = '';
  private timer: number = -1;
  private visible: boolean = false;
  private checking: boolean = false;
  private revision: number = 0;

  aboutToAppear(): void {
    this.dbPath = getContext(this).filesDir + '/persona.db';
    try {
      this.vaultExists = fileIo.accessSync(this.dbPath);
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
    this.unlocked = false;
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
        if (this.unlocked && !result.unlocked) {
          this.status = '会话已锁定，请重新解锁';
        }
        this.unlocked = result.unlocked;
      }
    } catch {
      if (this.visible && revision === this.revision) {
        this.unlocked = false;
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
    } catch {
      this.status = '无法打开保险库';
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
      this.status = result.success ? '已锁定' : `锁定失败：${result.error ?? '未知错误'}`;
    } catch {
      this.status = '无法锁定保险库';
    } finally {
      this.busy = false;
    }
  }

  build() {
    Column({ space: 16 }) {
      Text(this.status).fontSize(16).width('100%')
      if (this.unlocked) {
        Button('锁定').width('100%').enabled(!this.busy).onClick(() => {
          this.lock();
        })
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
      }
    }
    .width('100%')
    .height('100%')
    .padding(24)
  }
}
