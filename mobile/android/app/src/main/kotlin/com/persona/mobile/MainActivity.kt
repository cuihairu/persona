package com.persona.mobile

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.tabs.TabLayout
import org.json.JSONObject

/**
 * Native first screen: verifies JNI bridge connectivity (version number) and
 * exercises the init/unlock/lock lifecycle. After unlocking it enters the
 * three-tab business area (Data = credential list + entry creation + metadata
 * edit (`MOBILE-ANDROID-002`) /
 * Tools = password generator + refresh + lock / Settings = bridge and vault
 * info); the credential list is fetched through the business FFI
 * (`persona_credential_search`, envelope `{"ok":bool,"error"?,"data":[]}`) and
 * only metadata is displayed, with no decryption; entry creation rides
 * `persona_credential_create_auto` (`MOBILE-ANDROID-001`), which resolves the
 * owning identity natively; the Tools generator rides the pure-computation
 * `persona_generate_password` bridge (`MOBILE-ANDROID-003`).
 */
class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private lateinit var password: EditText
    private lateinit var lockScreen: View
    private lateinit var tabLayout: TabLayout
    private lateinit var tabContainer: View
    private lateinit var dataContainer: View
    private lateinit var toolsContainer: View
    private lateinit var settingsContainer: View
    private lateinit var credentialList: LinearLayout
    private lateinit var credentialCount: TextView
    private lateinit var credentialEmpty: TextView
    private lateinit var entryName: EditText
    private lateinit var entryUsername: EditText
    private lateinit var entryPassword: EditText
    private lateinit var genLength: EditText
    private lateinit var genUpper: CheckBox
    private lateinit var genLower: CheckBox
    private lateinit var genDigits: CheckBox
    private lateinit var genSymbols: CheckBox
    private lateinit var genResult: TextView
    private lateinit var genCopyButton: Button
    private lateinit var editName: EditText
    private lateinit var editUsername: EditText
    private lateinit var editNotes: EditText
    private lateinit var editSaveButton: Button
    private lateinit var editCancelButton: Button

    /** Last generated password, the copy button's source (memory only). */
    private var lastPassword: String? = null

    /** List items from the last search, position-aligned with the rendered
     * rows — the row click reads id/name/username from here (UI thread). */
    private var listedCredentials: List<org.json.JSONObject> = emptyList()

    /** Credential being edited, null = edit form idle (buttons disabled). */
    private var editingId: String? = null
    private lateinit var settingsBridge: TextView
    private lateinit var settingsVersion: TextView
    private lateinit var settingsVault: TextView
    private lateinit var settingsCount: TextView
    private lateinit var remoteServer: EditText
    private lateinit var remoteBootstrap: EditText
    private lateinit var remoteDevice: EditText
    private lateinit var remotePassword: EditText
    private lateinit var remoteStatus: TextView
    private lateinit var remoteDeviceList: LinearLayout

    /** Short-lived Bearer from the last SRP login (server TTL 15 min; held in
     * memory only — a process restart just logs in again). */
    @Volatile
    private var remoteToken: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        status = findViewById(R.id.status)
        password = findViewById(R.id.master_password)
        lockScreen = findViewById(R.id.lock_screen)
        tabLayout = findViewById(R.id.tab_layout)
        tabContainer = findViewById(R.id.tab_container)
        dataContainer = findViewById(R.id.data_container)
        toolsContainer = findViewById(R.id.tools_container)
        settingsContainer = findViewById(R.id.settings_container)
        credentialList = findViewById(R.id.credential_list)
        credentialCount = findViewById(R.id.credential_count)
        credentialEmpty = findViewById(R.id.credential_empty)
        entryName = findViewById(R.id.entry_name)
        entryUsername = findViewById(R.id.entry_username)
        entryPassword = findViewById(R.id.entry_password)
        genLength = findViewById(R.id.gen_length)
        genUpper = findViewById(R.id.gen_upper)
        genLower = findViewById(R.id.gen_lower)
        genDigits = findViewById(R.id.gen_digits)
        genSymbols = findViewById(R.id.gen_symbols)
        genResult = findViewById(R.id.gen_result)
        genCopyButton = findViewById(R.id.gen_copy_button)
        editName = findViewById(R.id.edit_name)
        editUsername = findViewById(R.id.edit_username)
        editNotes = findViewById(R.id.edit_notes)
        editSaveButton = findViewById(R.id.edit_save_button)
        editCancelButton = findViewById(R.id.edit_cancel_button)
        settingsBridge = findViewById(R.id.settings_bridge_value)
        settingsVersion = findViewById(R.id.settings_version_value)
        settingsVault = findViewById(R.id.settings_vault_value)
        settingsCount = findViewById(R.id.settings_count_value)
        remoteServer = findViewById(R.id.remote_server)
        remoteBootstrap = findViewById(R.id.remote_bootstrap)
        remoteDevice = findViewById(R.id.remote_device)
        remotePassword = findViewById(R.id.remote_password)
        remoteStatus = findViewById(R.id.remote_status)
        remoteDeviceList = findViewById(R.id.remote_device_list)

        // Default device name identifies this phone: the server's login-awareness
        // ledger keys on it (PERSONA-DEVALERT-001). Sanitized to the charset the
        // server's device-name validator accepts.
        remoteDevice.setText(
            "android-" + Build.MODEL.orEmpty().replace(Regex("[^A-Za-z0-9._-]"), "-")
                .trim('-').take(48)
        )

        status.text = runCatching {
            PersonaBridge.personaInit()
            // The version may be null when the runtime has not started — the display layer falls back to "unknown" rather than crashing
            "桥已连通 · persona ${PersonaBridge.personaVersion() ?: "未知"}"
        }.getOrElse { "桥加载失败：${it.message}" }

        val initButton = findViewById<Button>(R.id.init_button)
        val unlockButton = findViewById<Button>(R.id.unlock_button)
        val lockButton = findViewById<Button>(R.id.lock_button)
        val reloadButton = findViewById<Button>(R.id.reload_button)

        initButton.setOnClickListener { submit(initial = true) }
        unlockButton.setOnClickListener { submit(initial = false) }
        lockButton.setOnClickListener {
            val (ok, error) = PersonaBridge.parseResult(PersonaBridge.personaServiceLock())
            status.text = if (ok) "已锁定" else "锁定失败：$error"
            refreshUnlockState()
        }
        // 密码生成器（MOBILE-ANDROID-003）：选项文本 UI 线程读，桥调用自有
        // 线程（桥出参走 JSON 信封，纯计算但也别占 UI 线程）；复制是纯本地
        // ClipboardManager 写入，无需线程。
        findViewById<Button>(R.id.gen_button).setOnClickListener { view ->
            view.isEnabled = false
            Thread {
                generatePassword(view)
            }.start()
        }
        genCopyButton.setOnClickListener {
            val pw = lastPassword
            if (pw == null) {
                status.text = "先生成密码再复制"
            } else {
                val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("persona password", pw))
                status.text = "已复制 ${pw.length} 位密码"
            }
        }

        reloadButton.setOnClickListener {
            refreshDataTab()
            status.text = "凭据列表已刷新"
        }

        // 新建条目（MOBILE-ANDROID-001）：widget 文本在 UI 线程读取，桥调用在
        // 自有线程跑——UI 线程绝不等原生层（原生侧阻塞在 tokio runtime 上），
        // 与 remote 面同一线程纪律。
        findViewById<Button>(R.id.create_entry_button).setOnClickListener { view ->
            view.isEnabled = false
            Thread {
                createEntry(
                    entryName.text.toString().trim(),
                    entryUsername.text.toString().trim(),
                    entryPassword.text.toString(),
                    view,
                )
            }.start()
        }

        // 编辑条目（MOBILE-ANDROID-002）：行点击只读列表快照并填表（UI 线程），
        // 保存走自有线程的桥调用；取消不发任何调用。
        editSaveButton.setOnClickListener { view ->
            val id = editingId
            if (id == null) {
                status.text = "先点列表行选择要编辑的条目"
                return@setOnClickListener
            }
            val name = editName.text.toString().trim()
            if (name.isEmpty()) {
                status.text = "条目名称不能为空"
                return@setOnClickListener
            }
            view.isEnabled = false
            Thread {
                saveEntry(
                    id,
                    name,
                    editUsername.text.toString(),
                    editNotes.text.toString(),
                    view,
                )
            }.start()
        }
        editCancelButton.setOnClickListener {
            exitEditMode()
            status.text = "已取消编辑（未发送任何更改）"
        }

        // Remote-auth wiring (Settings tab): widget text is read here on the
        // UI thread, then the bridge call runs on its own thread — the UI
        // thread must never wait on the network (the native side blocks on
        // its tokio runtime).
        findViewById<Button>(R.id.remote_register_button).setOnClickListener { view ->
            view.isEnabled = false
            Thread {
                remoteRegister(
                    remoteServer.text.toString().trim().trimEnd('/'),
                    remoteBootstrap.text.toString().trim(),
                    remoteDevice.text.toString().trim(),
                    remotePassword.text.toString(),
                    view,
                )
            }.start()
        }
        findViewById<Button>(R.id.remote_login_button).setOnClickListener { view ->
            view.isEnabled = false
            Thread {
                remoteLogin(
                    remoteServer.text.toString().trim().trimEnd('/'),
                    remoteDevice.text.toString().trim(),
                    remotePassword.text.toString(),
                    view,
                )
            }.start()
        }
        findViewById<Button>(R.id.remote_devices_button).setOnClickListener { _ ->
            Thread {
                refreshRemoteDevices(remoteServer.text.toString().trim().trimEnd('/'))
            }.start()
        }

        for (label in listOf(R.string.tab_data, R.string.tab_tools, R.string.tab_settings)) {
            tabLayout.addTab(tabLayout.newTab().setText(label))
        }
        tabLayout.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabSelected(tab: TabLayout.Tab) = showTab(tab.position)
            override fun onTabUnselected(tab: TabLayout.Tab) {}
            override fun onTabReselected(tab: TabLayout.Tab) {}
        })

        refreshUnlockState()
    }

    private fun submit(initial: Boolean) {
        val master = password.text.toString()
        if (master.isEmpty()) {
            status.text = "请输入主密码"
            return
        }
        val dbPath = getDatabasePath("persona.db").absolutePath
        // On first install the databases/ parent directory does not exist, and SQLite
        // mode=rwc creates the file but not the directory — create the directory first,
        // then hand it to the native layer (confirmed during the 2026-10-11 build walkthrough)
        getDatabasePath("persona.db").parentFile?.mkdirs()
        val json = if (initial) {
            PersonaBridge.personaServiceInit(dbPath, master)
        } else {
            PersonaBridge.personaServiceUnlock(master)
        }
        val (ok, error) = PersonaBridge.parseResult(json)
        status.text = if (ok) {
            if (initial) "初始化成功（已解锁）" else "解锁成功"
        } else {
            "${if (initial) "初始化" else "解锁"}失败：$error"
        }
        password.text.clear()
        refreshUnlockState()
    }

    private fun refreshUnlockState() {
        val unlocked = runCatching { PersonaBridge.personaServiceIsUnlocked() }.getOrDefault(false)
        findViewById<Button>(R.id.lock_button).visibility =
            if (unlocked) View.VISIBLE else View.GONE
        lockScreen.visibility = if (unlocked) View.GONE else View.VISIBLE
        tabLayout.visibility = if (unlocked) View.VISIBLE else View.GONE
        tabContainer.visibility = if (unlocked) View.VISIBLE else View.GONE
        if (unlocked) {
            settingsBridge.text = "已连通"
            settingsVersion.text = PersonaBridge.personaVersion() ?: "未知"
            settingsVault.text = getDatabasePath("persona.db").absolutePath
            showTab(tabLayout.selectedTabPosition.coerceAtLeast(0))
            refreshDataTab()
        }
    }

    private fun showTab(position: Int) {
        dataContainer.visibility = if (position == 0) View.VISIBLE else View.GONE
        toolsContainer.visibility = if (position == 1) View.VISIBLE else View.GONE
        settingsContainer.visibility = if (position == 2) View.VISIBLE else View.GONE
    }

    private fun refreshDataTab() {
        credentialList.removeAllViews()
        credentialEmpty.text = getString(R.string.credential_empty)
        val (ok, error, payload) =
            PersonaBridge.parseBusiness(PersonaBridge.personaCredentialSearch(""))
        if (!ok) {
            credentialCount.text = "加载失败"
            credentialEmpty.text = error ?: "未知错误"
            credentialEmpty.visibility = View.VISIBLE
            return
        }
        val items = payload?.optJSONArray("data") ?: org.json.JSONArray()
        credentialCount.text = "共 ${items.length()} 条凭据"
        settingsCount.text = "${items.length()} 条"
        credentialEmpty.visibility = if (items.length() == 0) View.VISIBLE else View.GONE
        listedCredentials = (0 until items.length()).mapNotNull { items.optJSONObject(it) }
        for ((i, item) in listedCredentials.withIndex()) {
            val row = layoutInflater.inflate(R.layout.credential_row, credentialList, false)
            row.findViewById<TextView>(R.id.row_name).text = item.optString("name")
            // org.json's optString returns the literal "null" for JSON null, so treat it as empty
            val meta = listOf(
                item.optString("username", "").takeIf { it.isNotBlank() && it != "null" },
                item.optString("credential_type", "").takeIf { it.isNotBlank() && it != "null" },
            ).filterNotNull().joinToString(" · ")
            row.findViewById<TextView>(R.id.row_meta).text = meta
            // 行点击进入编辑（MOBILE-ANDROID-002）：position 对齐 listedCredentials
            row.setOnClickListener { loadEntryForEdit(i) }
            credentialList.addView(row)
        }
    }

    // ---- 新建登录条目（数据 tab，MOBILE-ANDROID-001）：归属分身由原生层自解析
    // （取首个分身，空库自动配「默认分身」），Kotlin 侧不铸造 UUID、不拼分身 JSON。 ----

    private fun createEntry(name: String, username: String, password: String, button: View) {
        if (name.isEmpty() || password.isEmpty()) {
            runOnUiThread {
                status.text = "请填写条目名称与密码"
                button.isEnabled = true
            }
            return
        }
        // externally tagged 密文载荷 {"Password": {...}}；用户名/邮箱映射到
        // email 记录字段（与桌面/QA 同口径），留空即 null；等级取 High（密码类语义）
        val email = username.ifEmpty { null }
        val payload = org.json.JSONObject().apply {
            put("name", name)
            put("credential_type", "Password")
            put("security_level", "High")
            put(
                "credential_data",
                org.json.JSONObject().apply {
                    put(
                        "Password",
                        org.json.JSONObject().apply {
                            put("password", password)
                            put("email", email ?: org.json.JSONObject.NULL)
                            put("security_questions", org.json.JSONArray())
                        },
                    )
                },
            )
        }
        val (ok, error) =
            PersonaBridge.parseBusiness(PersonaBridge.personaCredentialCreate(payload.toString()))
        runOnUiThread {
            if (ok) {
                entryName.text.clear()
                entryUsername.text.clear()
                entryPassword.text.clear()
                status.text = "已创建：$name（列表已刷新）"
                refreshDataTab()
            } else {
                status.text = "创建失败：$error"
            }
            button.isEnabled = true
        }
    }

    // ---- 编辑条目（数据 tab，MOBILE-ANDROID-002）：persona_credential_update
    // 元数据补丁（仅传字段变更，空串=清空 url/username/notes，桌面同契约）；
    // 密文编辑需先有 credential_data 读接口（update_data 会拿不到既有 email
    // 而误清它），不在本面。 ----

    private fun loadEntryForEdit(position: Int) {
        val item = listedCredentials.getOrNull(position) ?: return
        editingId = item.optString("id")
        editName.setText(item.optString("name"))
        editUsername.setText(item.optString("username").takeIf { it != "null" } ?: "")
        editNotes.setText(item.optString("notes").takeIf { it != "null" } ?: "")
        editSaveButton.isEnabled = true
        editCancelButton.isEnabled = true
        status.text = "编辑：${item.optString("name")}"
    }

    private fun exitEditMode() {
        editingId = null
        editName.text.clear()
        editUsername.text.clear()
        editNotes.text.clear()
        editSaveButton.isEnabled = false
        editCancelButton.isEnabled = false
    }

    private fun saveEntry(
        id: String,
        name: String,
        username: String,
        notes: String,
        button: View,
    ) {
        // 名称必填（trim 后判空）；username/notes 原样发送——空串即清空，
        // 与桌面 UpdateCredentialRequest 同契约
        val payload = org.json.JSONObject().apply {
            put("credential_id", id)
            put("name", name)
            put("username", username)
            put("notes", notes)
        }
        val (ok, error) =
            PersonaBridge.parseBusiness(PersonaBridge.personaCredentialUpdate(payload.toString()))
        runOnUiThread {
            if (ok) {
                exitEditMode()
                status.text = "已更新：$name"
                refreshDataTab()
            } else {
                status.text = "更新失败：$error"
            }
            button.isEnabled = true
        }
    }

    // ---- 密码生成器（工具 tab，MOBILE-ANDROID-003）：转发 MOBILE-CORE-002
    // 的纯计算桥 persona_generate_password，无需解锁/初始化。长度越界不在
    // Kotlin 侧特判：>256 由原生层钳制（桌面滑条兜底口径），<4 由 core 校验
    // 响亮拒绝——两侧一套口径，避免双重钳制语义。 ----

    private fun generatePassword(button: View) {
        val length = genLength.text.toString().toIntOrNull() ?: 16
        val payload = org.json.JSONObject().apply {
            put("length", length)
            put("include_uppercase", genUpper.isChecked)
            put("include_lowercase", genLower.isChecked)
            put("include_numbers", genDigits.isChecked)
            put("include_symbols", genSymbols.isChecked)
        }
        val (ok, error, envelope) =
            PersonaBridge.parseBusiness(PersonaBridge.personaGeneratePassword(payload.toString()))
        runOnUiThread {
            if (ok) {
                val passwords = envelope?.optJSONObject("data")?.optJSONArray("passwords")
                val first =
                    if (passwords != null && passwords.length() > 0) passwords.optString(0) else null
                if (first.isNullOrEmpty()) {
                    status.text = "生成失败：空结果"
                } else {
                    lastPassword = first
                    genResult.text = first
                    genCopyButton.isEnabled = true
                    status.text = "已生成 ${first.length} 位密码"
                }
            } else {
                status.text = "生成失败：$error"
            }
            button.isEnabled = true
        }
    }

    // ---- Remote auth (Settings tab): the mobile side of the server's
    // login-awareness surface — an SRP login IS the fingerprint report
    // (device name + peer IP + time land in the server ledger). ----

    private fun requireRemoteButton(button: View, enabled: Boolean) {
        runOnUiThread { button.isEnabled = enabled }
    }

    private fun remoteStatusText(text: String) {
        runOnUiThread { remoteStatus.text = text }
    }

    private fun remoteRegister(base: String, bearer: String, name: String, pass: String, button: View) {
        if (base.isEmpty() || bearer.isEmpty() || name.isEmpty() || pass.isEmpty()) {
            remoteStatusText("请填写服务器地址、引导令牌、设备名与设备密码")
            requireRemoteButton(button, true)
            return
        }
        val (ok, error, payload) =
            PersonaBridge.parseBusiness(PersonaBridge.personaRemoteRegisterDevice(base, bearer, name, pass))
        runOnUiThread {
            // payload is the whole envelope; the business value lives under data
            val device = payload?.optJSONObject("data")?.optString("device")
                ?.takeIf { it.isNotEmpty() } ?: name
            remoteStatus.text = if (ok) {
                "设备已注册：$device（密码即 SRP 登录密码）"
            } else {
                "注册失败：$error"
            }
            button.isEnabled = true
        }
    }

    private fun remoteLogin(base: String, name: String, pass: String, button: View) {
        if (base.isEmpty() || name.isEmpty() || pass.isEmpty()) {
            remoteStatusText("请填写服务器地址、设备名与设备密码")
            requireRemoteButton(button, true)
            return
        }
        val (ok, error, payload) =
            PersonaBridge.parseBusiness(PersonaBridge.personaRemoteLogin(base, name, pass))
        if (!ok) {
            remoteStatusText("登录失败：$error")
            requireRemoteButton(button, true)
            return
        }
        // payload is the whole envelope; the business value lives under data
        val data = payload?.optJSONObject("data")
        remoteToken = data?.optString("token")?.takeIf { it.isNotEmpty() }
        val expires = data?.optLong("expires_in_secs") ?: 0L
        val fingerprint = data?.optString("session_key_fingerprint").orEmpty().take(12)
        remoteStatusText("SRP 登录成功：$name（指纹已上报 · 令牌 ${expires}s · 会话 ${fingerprint}…）")
        requireRemoteButton(button, true)
        refreshRemoteDevices(base)
    }

    private fun refreshRemoteDevices(base: String) {
        val token = remoteToken
        if (base.isEmpty() || token == null) {
            remoteStatusText("先 SRP 登录拿到令牌，再刷新设备清单")
            return
        }
        val (ok, error, payload) =
            PersonaBridge.parseBusiness(PersonaBridge.personaRemoteDevices(base, token))
        if (!ok) {
            remoteStatusText("设备清单获取失败：$error")
            return
        }
        val devices = payload?.optJSONObject("data")?.optJSONArray("devices")
            ?: org.json.JSONArray()
        runOnUiThread {
            remoteDeviceList.removeAllViews()
            for (i in 0 until devices.length()) {
                val d = devices.optJSONObject(i) ?: continue
                val row = layoutInflater.inflate(R.layout.credential_row, remoteDeviceList, false)
                row.findViewById<TextView>(R.id.row_name).text = d.optString("device")
                val meta = listOf(
                    d.optString("last_ip", "").takeIf { it.isNotBlank() && it != "null" },
                    d.optString("last_geo", "").takeIf { it.isNotBlank() && it != "null" },
                    "ok=${d.optLong("ok_count", 0)}",
                    "fail=${d.optLong("fail_count", 0)}",
                ).filterNotNull().joinToString(" · ")
                row.findViewById<TextView>(R.id.row_meta).text = meta
                remoteDeviceList.addView(row)
            }
            remoteStatus.text = "设备清单（${devices.length()} 台）"
        }
    }
}
