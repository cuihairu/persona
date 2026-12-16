package com.persona.mobile

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.text.InputType
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import java.util.concurrent.Executors
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AlertDialog
import com.google.android.material.tabs.TabLayout
import org.json.JSONObject
import java.nio.ByteBuffer
import javax.crypto.Cipher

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
    private lateinit var entryUrl: EditText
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
    private lateinit var editUrl: EditText
    private lateinit var initButton: Button
    private lateinit var biometricUnlockButton: Button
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

    private data class RemoteSession(val base: String, val token: String)
    private var remoteSession: RemoteSession? = null
    private val handler = Handler(Looper.getMainLooper())
    private var epoch = 0
    @Volatile private var foreground = false
    private var unlocked = false
    private var sessionBusy = false
    private lateinit var biometricVault: AndroidBiometricVault
    @Volatile private var pendingBiometricKeyBuffer: ByteBuffer? = null
    private var biometricAttemptId = 0
    private val network = Executors.newSingleThreadExecutor()

    companion object {
        private val vault = Executors.newSingleThreadExecutor()
        private var serviceOpened = false // Accessed only on the vault worker.
        @Volatile private var bridgeReady = false // Written on the vault worker, read on main in submit().
    }

    private val pollSession = object : Runnable {
        override fun run() {
            if (!foreground) return
            if (!sessionBusy) {
                runVault({
                    runCatching { PersonaBridge.personaServiceIsUnlocked() }
                }) { result ->
                    val open = result.getOrDefault(false)
                    val message = when {
                        result.isFailure -> "无法读取保险库状态"
                        !open && unlocked -> "会话已锁定，请重新解锁"
                        else -> null
                    }
                    showSession(open, message)
                    handler.postDelayed(this, 1_000)
                }
            } else {
                handler.postDelayed(this, 1_000)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        foreground = true
        // Work in flight across onPause is discarded by the epoch guard in
        // runWorker, so the buttons that work disabled would stay dead —
        // restore them before anything schedules new work.
        initButton.isEnabled = true
        setActionsEnabled(true)
        initButton.setText(if (getDatabasePath("persona.db").exists()) R.string.unlock_action else R.string.init_action)
        handler.post(pollSession)
    }

    override fun onPause() {
        foreground = false
        epoch++
        biometricAttemptId++
        pendingBiometricKeyBuffer?.let(::wipe)
        pendingBiometricKeyBuffer = null
        handler.removeCallbacks(pollSession)
        sessionBusy = false
        if (!unlocked) clearSessionViews()
        showSession(false)
        status.text = ""
        super.onPause()
    }

    override fun onDestroy() {
        network.shutdownNow()
        super.onDestroy()
    }

    private fun <T> runVault(work: () -> T, complete: (T) -> Unit) =
        runWorker(vault, work, complete)

    private fun <T> runWorker(
        executor: java.util.concurrent.ExecutorService,
        work: () -> T,
        complete: (T) -> Unit,
    ) {
        val requestEpoch = epoch
        executor.execute {
            val result = runCatching(work)
            runOnUiThread {
                if (!foreground || epoch != requestEpoch || isDestroyed) return@runOnUiThread
                result.onSuccess(complete).onFailure {
                    sessionBusy = false
                    status.text = "操作失败：${it.message}"
                    setActionsEnabled(true)
                    refreshBiometricControls()
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_main)
        biometricVault = AndroidBiometricVault(this)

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
        entryUrl = findViewById(R.id.entry_url)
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
        editUrl = findViewById(R.id.edit_url)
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

        // The JNI bootstrap blocks until the native runtime is up — keep it off
        // the main thread. This completion deliberately bypasses runWorker's
        // foreground/epoch guard (onCreate runs before onResume flips
        // `foreground`), and submit() gates on bridgeReady so no vault call can
        // reach the bridge before personaInit has finished.
        vault.execute {
            val text = runCatching {
                PersonaBridge.personaInit()
                // The version may be null when the runtime has not started — the display layer falls back to "unknown" rather than crashing
                "桥已连通 · persona ${PersonaBridge.personaVersion() ?: "未知"}"
            }.getOrElse { "桥加载失败：${it.message}" }
            bridgeReady = true
            runOnUiThread { status.text = text }
        }

        initButton = findViewById(R.id.init_button)
        initButton.setOnClickListener { submit() }
        biometricUnlockButton = findViewById(R.id.biometric_unlock_button)
        biometricUnlockButton.setOnClickListener { unlockWithBiometrics() }
        findViewById<Button>(R.id.biometric_enable_button).setOnClickListener {
            if (biometricVault.isEnabled) disableBiometrics() else enableBiometrics()
        }
        findViewById<Button>(R.id.lock_button).setOnClickListener {
            if (sessionBusy) return@setOnClickListener
            epoch++
            showSession(false, "正在锁定…")
            sessionBusy = true
            initButton.isEnabled = false
            runVault({ PersonaBridge.parseResult(PersonaBridge.personaServiceLock()) }) { (ok, error) ->
                sessionBusy = false
                initButton.isEnabled = true
                status.text = if (ok) "已锁定" else "锁定失败：$error"
                handler.removeCallbacks(pollSession)
                handler.post(pollSession)
            }
        }
        findViewById<Button>(R.id.gen_button).setOnClickListener { view -> generatePassword(view) }
        genCopyButton.setOnClickListener { copyGeneratedPassword() }
        findViewById<Button>(R.id.reload_button).setOnClickListener { refreshDataTab() }

        findViewById<Button>(R.id.create_entry_button).setOnClickListener { view ->
            createEntry(
                entryName.text.toString().trim(),
                entryUsername.text.toString().trim(),
                entryUrl.text.toString().trim(),
                entryPassword.text.toString(),
                view,
            )
        }
        editSaveButton.setOnClickListener { view ->
            val id = editingId ?: return@setOnClickListener
            val name = editName.text.toString().trim()
            if (name.isEmpty()) {
                status.text = "条目名称不能为空"
                return@setOnClickListener
            }
            saveEntry(id, name, editUsername.text.toString(), editUrl.text.toString(), editNotes.text.toString(), view)
        }
        editCancelButton.setOnClickListener {
            exitEditMode()
            status.text = "已取消编辑"
        }

        findViewById<Button>(R.id.remote_register_button).setOnClickListener { view ->
            remoteRegister(
                serverAddress(),
                remoteBootstrap.text.toString().trim(),
                remoteDevice.text.toString().trim(),
                remotePassword.text.toString(),
                view,
            )
        }
        findViewById<Button>(R.id.remote_login_button).setOnClickListener { view ->
            remoteLogin(serverAddress(), remoteDevice.text.toString().trim(), remotePassword.text.toString(), view)
        }
        findViewById<Button>(R.id.remote_devices_button).setOnClickListener { refreshRemoteDevices() }
        remoteServer.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                remoteSession = null
                remoteDeviceList.removeAllViews()
                remoteStatus.text = ""
            }
            override fun afterTextChanged(s: android.text.Editable?) = Unit
        })

        for (label in listOf(R.string.tab_data, R.string.tab_tools, R.string.tab_settings)) {
            tabLayout.addTab(tabLayout.newTab().setText(label))
        }
        tabLayout.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabSelected(tab: TabLayout.Tab) = showTab(tab.position)
            override fun onTabUnselected(tab: TabLayout.Tab) {}
            override fun onTabReselected(tab: TabLayout.Tab) {}
        })

        clearSessionViews()
        showSession(false)
    }

    private fun submit() {
        if (sessionBusy) return
        if (!bridgeReady) {
            status.text = "桥初始化中，请稍候"
            return
        }
        val master = password.text.toString()
        if (master.isEmpty()) {
            status.text = "请输入主密码"
            return
        }
        val db = getDatabasePath("persona.db")
        password.text.clear()
        sessionBusy = true
        initButton.isEnabled = false
        status.text = "正在打开保险库…"
        runVault({
            db.parentFile?.mkdirs()
            val response = if (serviceOpened) PersonaBridge.personaServiceUnlock(master)
                else PersonaBridge.personaServiceInit(db.absolutePath, master)
            PersonaBridge.parseResult(response).also { if (it.first) serviceOpened = true }
        }) { (ok, error) ->
            sessionBusy = false
            initButton.isEnabled = true
            if (ok) initButton.setText(R.string.unlock_action)
            showSession(ok, if (ok) "已解锁" else "打开保险库失败：$error")
        }
    }

    private fun enableBiometrics() {
        if (sessionBusy || !unlocked) return
        if (!biometricVault.canAuthenticate()) {
            status.text = "此设备没有可用的强生物识别能力，保险库仍由主密码保护"
            return
        }
        val field = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            hint = getString(R.string.master_password_hint)
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.biometric_enable_action)
            .setMessage("请再次输入主密码，验证后将只把主密钥密文保存在本机。")
            .setView(field)
            .setNegativeButton("取消", null)
            .setPositiveButton("继续", null)
            .create().also { dialog ->
                dialog.setOnShowListener {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        val master = field.text.toString()
                        field.text.clear()
                        if (master.isEmpty()) {
                            status.text = "请输入主密码"
                            return@setOnClickListener
                        }
                        dialog.dismiss()
                        val keyBuffer = ByteBuffer.allocateDirect(32)
                        pendingBiometricKeyBuffer = keyBuffer
                        val attemptId = ++biometricAttemptId
                        sessionBusy = true
                        setActionsEnabled(false)
                        runVault({
                            val (ok, reason) = PersonaBridge.parseResult(
                                PersonaBridge.personaServiceDeriveMasterKeyForBiometric(master, keyBuffer),
                            )
                            if (!ok) {
                                wipe(keyBuffer)
                                pendingBiometricKeyBuffer = null
                                throw IllegalStateException("主密码验证失败：${reason ?: "未知错误"}")
                            }
                            if (!foreground || attemptId != biometricAttemptId) {
                                wipe(keyBuffer)
                                pendingBiometricKeyBuffer = null
                                throw IllegalStateException("页面已离开，已取消生物识别设置")
                            }
                            keyBuffer.position(0)
                            try {
                                biometricVault.newEncryptCipher()
                            } catch (failure: Throwable) {
                                wipe(keyBuffer)
                                pendingBiometricKeyBuffer = null
                                throw failure
                            }
                        }) { cipher ->
                            biometricVault.authenticate(cipher, "启用生物识别解锁") { authenticated ->
                                if (!foreground || attemptId != biometricAttemptId || isDestroyed) {
                                    wipe(keyBuffer)
                                    pendingBiometricKeyBuffer = null
                                    return@authenticate
                                }
                                authenticated.fold(
                                    onSuccess = { authCipher ->
                                        runVault({
                                            val encrypted = ByteBuffer.allocateDirect(64)
                                            try {
                                                authCipher.doFinal(keyBuffer, encrypted)
                                                val ciphertext = ByteArray(encrypted.position())
                                                encrypted.flip()
                                                encrypted.get(ciphertext)
                                                biometricVault.saveWrappedKey(authCipher.iv, ciphertext)
                                                ciphertext.fill(0)
                                            } finally {
                                                wipe(keyBuffer)
                                                wipe(encrypted)
                                                pendingBiometricKeyBuffer = null
                                            }
                                        }) {
                                            sessionBusy = false
                                            setActionsEnabled(true)
                                            status.text = "已启用生物识别解锁"
                                            refreshBiometricControls()
                                        }
                                    },
                                    onFailure = { error ->
                                        wipe(keyBuffer)
                                        pendingBiometricKeyBuffer = null
                                        sessionBusy = false
                                        setActionsEnabled(true)
                                        status.text = if (!foreground) "" else "启用生物识别失败：${error.message}"
                                    },
                                )
                            }
                        }
                    }
                }
                dialog.show()
            }
    }

    private fun unlockWithBiometrics() {
        if (sessionBusy || !bridgeReady) return
        if (!biometricVault.isEnabled || !biometricVault.canAuthenticate()) {
            status.text = "生物识别不可用，请使用主密码解锁"
            refreshBiometricControls()
            return
        }
        sessionBusy = true
        val attemptId = ++biometricAttemptId
        setActionsEnabled(false)
        initButton.isEnabled = false
        biometricUnlockButton.isEnabled = false
        status.text = "正在准备生物识别解锁…"
        runVault({
            if (!serviceOpened) {
                val (ok, reason) = PersonaBridge.parseResult(
                    PersonaBridge.personaServiceInitLocked(getDatabasePath("persona.db").absolutePath),
                )
                if (!ok) throw IllegalStateException("打开锁定保险库失败：${reason ?: "未知错误"}")
                serviceOpened = true
            }
            biometricVault.newDecryptCipher()
        }) { cipher ->
            biometricVault.authenticate(cipher, "解锁 Persona") { authenticated ->
                if (!foreground || attemptId != biometricAttemptId || isDestroyed) return@authenticate
                authenticated.fold(
                    onSuccess = { authCipher ->
                        if (!foreground || isDestroyed) return@fold
                        runVault({
                            val ciphertext = biometricVault.wrappedKey()
                            val input = ByteBuffer.allocateDirect(ciphertext.size).apply { put(ciphertext); flip() }
                            val key = ByteBuffer.allocateDirect(32)
                            ciphertext.fill(0)
                            try {
                                authCipher.doFinal(input, key)
                                if (!foreground || attemptId != biometricAttemptId) {
                                    throw IllegalStateException("页面已离开，已取消生物识别解锁")
                                }
                                key.position(0)
                                PersonaBridge.parseResult(PersonaBridge.personaServiceUnlockWithMasterKey(key))
                            } finally {
                                wipe(input)
                                wipe(key)
                            }
                        }) { (ok, error) ->
                            sessionBusy = false
                            setActionsEnabled(true)
                            initButton.isEnabled = true
                            biometricUnlockButton.isEnabled = true
                            showSession(ok, if (ok) "已通过生物识别解锁" else "生物识别解锁失败，请使用主密码：${error ?: "密钥不可用"}")
                        }
                    },
                    onFailure = { error ->
                        sessionBusy = false
                        setActionsEnabled(true)
                        initButton.isEnabled = true
                        biometricUnlockButton.isEnabled = true
                        status.text = if (!foreground) "" else "生物识别已取消或不可用，请使用主密码：${error.message}"
                    },
                )
            }
        }
    }

    private fun refreshBiometricControls() {
        val existing = getDatabasePath("persona.db").exists()
        biometricUnlockButton.visibility = if (!unlocked && existing && biometricVault.isEnabled) View.VISIBLE else View.GONE
        biometricUnlockButton.isEnabled = !sessionBusy
        findViewById<Button>(R.id.biometric_enable_button).apply {
            visibility = if (unlocked) View.VISIBLE else View.GONE
            setText(if (biometricVault.isEnabled) R.string.biometric_disable_action else R.string.biometric_enable_action)
            isEnabled = !sessionBusy
        }
    }

    private fun disableBiometrics() {
        biometricVault.disable()
        refreshBiometricControls()
        status.text = "已关闭生物识别解锁；主密码仍可使用"
    }

    private fun wipe(buffer: ByteBuffer) {
        buffer.clear()
        while (buffer.hasRemaining()) buffer.put(0)
        buffer.clear()
    }

    private fun showSession(open: Boolean, message: String? = null) {
        val changed = unlocked != open
        unlocked = open
        if (!open && changed) epoch++
        if (message != null) status.text = message
        findViewById<Button>(R.id.lock_button).visibility = if (open) View.VISIBLE else View.GONE
        lockScreen.visibility = if (open || !foreground) View.GONE else View.VISIBLE
        tabLayout.visibility = if (open) View.VISIBLE else View.GONE
        tabContainer.visibility = if (open) View.VISIBLE else View.GONE
        refreshBiometricControls()
        if (open && changed) {
            settingsBridge.text = "已连通"
            settingsVault.text = getDatabasePath("persona.db").absolutePath
            runVault({ PersonaBridge.personaVersion() }) { settingsVersion.text = it ?: "未知" }
            showTab(tabLayout.selectedTabPosition.coerceAtLeast(0))
            refreshDataTab()
        } else if (!open && changed) {
            clearSessionViews()
        }
    }

    private fun clearSessionViews() {
        password.text.clear()
        credentialList.removeAllViews()
        listedCredentials = emptyList()
        // The count/empty labels are session state too: leaving the last
        // unlocked numbers on a locked session misstates the vault.
        credentialCount.text = ""
        credentialEmpty.text = ""
        credentialEmpty.visibility = View.GONE
        settingsCount.text = ""
        entryName.text.clear()
        entryUsername.text.clear()
        entryUrl.text.clear()
        entryPassword.text.clear()
        exitEditMode()
        lastPassword = null
        genResult.text = ""
        genCopyButton.isEnabled = false
        remoteSession = null
        remoteDeviceList.removeAllViews()
        remoteStatus.text = ""
        remoteBootstrap.text.clear()
        remotePassword.text.clear()
        setActionsEnabled(true)
    }

    private fun setActionsEnabled(enabled: Boolean) {
        for (id in listOf(R.id.init_button, R.id.biometric_unlock_button, R.id.biometric_enable_button,
            R.id.gen_button, R.id.create_entry_button,
            R.id.remote_login_button, R.id.remote_register_button)) {
            findViewById<View>(id).isEnabled = enabled
        }
        editSaveButton.isEnabled = enabled && editingId != null
        editCancelButton.isEnabled = enabled && editingId != null
    }

    private fun copyGeneratedPassword() {
        val secret = lastPassword ?: return
        val clip = ClipData.newPlainText("persona password", secret)
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(clip)
        status.text = "已复制 ${secret.length} 位密码"
    }

    private fun showTab(position: Int) {
        dataContainer.visibility = if (position == 0) View.VISIBLE else View.GONE
        toolsContainer.visibility = if (position == 1) View.VISIBLE else View.GONE
        settingsContainer.visibility = if (position == 2) View.VISIBLE else View.GONE
    }

    private fun refreshDataTab() {
        if (!unlocked) return
        runVault({ PersonaBridge.parseBusiness(PersonaBridge.personaCredentialSearch("")) }) { (ok, error, payload) ->
            credentialList.removeAllViews()
            credentialEmpty.text = getString(R.string.credential_empty)
            if (!ok) {
                listedCredentials = emptyList()
                credentialCount.text = "加载失败"
                credentialEmpty.text = error ?: "未知错误"
                credentialEmpty.visibility = View.VISIBLE
                return@runVault
            }
            val items = payload?.optJSONArray("data") ?: org.json.JSONArray()
            listedCredentials = (0 until items.length()).mapNotNull { items.optJSONObject(it) }
            credentialCount.text = "共 ${listedCredentials.size} 条凭据"
            settingsCount.text = "${listedCredentials.size} 条"
            credentialEmpty.visibility = if (listedCredentials.isEmpty()) View.VISIBLE else View.GONE
            for ((i, item) in listedCredentials.withIndex()) {
                val row = layoutInflater.inflate(R.layout.credential_row, credentialList, false)
                row.findViewById<TextView>(R.id.row_name).text = item.optString("name")
                row.findViewById<TextView>(R.id.row_meta).text =
                    listOf(item.optString("username", ""), item.optString("credential_type", ""))
                        .filter { it.isNotBlank() && it != "null" }.joinToString(" · ")
                row.setOnClickListener { if (editSaveButton.isEnabled || editingId == null) loadEntryForEdit(i) }
                credentialList.addView(row)
            }
        }
    }

    private fun createEntry(name: String, username: String, url: String, secret: String, button: View) {
        if (name.isEmpty() || secret.isEmpty()) {
            status.text = "请填写条目名称与密码"
            return
        }
        button.isEnabled = false
        val payload = JSONObject().apply {
            put("name", name)
            put("username", username.ifEmpty { null })
            put("url", url.ifEmpty { null })
            put("credential_type", "Password")
            put("security_level", "High")
            put("credential_data", JSONObject().put("Password", JSONObject()
                .put("password", secret)
                .put("email", username.ifEmpty { JSONObject.NULL })
                .put("security_questions", org.json.JSONArray())))
        }
        runVault({ PersonaBridge.parseBusiness(PersonaBridge.personaCredentialCreate(payload.toString())) }) { (ok, error) ->
            button.isEnabled = true
            if (ok) {
                entryName.text.clear()
                entryUsername.text.clear()
                entryUrl.text.clear()
                entryPassword.text.clear()
                status.text = "已创建：$name"
                refreshDataTab()
            } else status.text = "创建失败：$error"
        }
    }

    private fun loadEntryForEdit(position: Int) {
        val item = listedCredentials.getOrNull(position) ?: return
        editingId = item.optString("id")
        editName.setText(item.optString("name"))
        editUsername.setText(item.optString("username").takeIf { it != "null" } ?: "")
        editUrl.setText(item.optString("url", "").takeIf { it != "null" } ?: "")
        editNotes.setText(item.optString("notes").takeIf { it != "null" } ?: "")
        editSaveButton.isEnabled = true
        editCancelButton.isEnabled = true
        status.text = "编辑：${item.optString("name")}"
    }

    private fun exitEditMode() {
        editingId = null
        editName.text.clear()
        editUsername.text.clear()
        editUrl.text.clear()
        editNotes.text.clear()
        editSaveButton.isEnabled = false
        editCancelButton.isEnabled = false
    }

    private fun saveEntry(id: String, name: String, username: String, url: String, notes: String, button: View) {
        val payload = JSONObject().put("credential_id", id).put("name", name)
            .put("username", username).put("url", url).put("notes", notes)
        button.isEnabled = false
        editCancelButton.isEnabled = false
        runVault({ PersonaBridge.parseBusiness(PersonaBridge.personaCredentialUpdate(payload.toString())) }) { (ok, error) ->
            if (ok) {
                exitEditMode()
                status.text = "已更新：$name"
                refreshDataTab()
            } else {
                status.text = "更新失败：$error"
                button.isEnabled = true
                editCancelButton.isEnabled = true
            }
        }
    }

    private fun generatePassword(button: View) {
        val payload = JSONObject().apply {
            put("length", genLength.text.toString().toIntOrNull() ?: 16)
            put("include_uppercase", genUpper.isChecked)
            put("include_lowercase", genLower.isChecked)
            put("include_numbers", genDigits.isChecked)
            put("include_symbols", genSymbols.isChecked)
        }
        button.isEnabled = false
        runVault({ PersonaBridge.parseBusiness(PersonaBridge.personaGeneratePassword(payload.toString())) }) { (ok, error, envelope) ->
            val first = envelope?.optJSONObject("data")?.optJSONArray("passwords")?.optString(0)
            if (ok && !first.isNullOrEmpty()) {
                lastPassword = first
                genResult.text = first
                genCopyButton.isEnabled = true
                status.text = "已生成 ${first.length} 位密码"
            } else status.text = "生成失败：${error ?: "空结果"}"
            button.isEnabled = true
        }
    }

    private fun serverAddress() = remoteServer.text.toString().trim().trimEnd('/')

    private fun remoteRegister(base: String, bearer: String, name: String, pass: String, button: View) {
        if (base.isEmpty() || bearer.isEmpty() || name.isEmpty() || pass.isEmpty()) {
            remoteStatus.text = "请填写服务器地址、引导令牌、设备名与设备密码"
            return
        }
        remoteBootstrap.text.clear()
        button.isEnabled = false
        runWorker(network, {
            PersonaBridge.parseBusiness(PersonaBridge.personaRemoteRegisterDevice(base, bearer, name, pass))
        }) { (ok, error) ->
            button.isEnabled = true
            if (base == serverAddress()) remoteStatus.text = if (ok) "设备已注册：$name" else "注册失败：$error"
        }
    }

    private fun remoteLogin(base: String, name: String, pass: String, button: View) {
        if (base.isEmpty() || name.isEmpty() || pass.isEmpty()) {
            remoteStatus.text = "请填写服务器地址、设备名与设备密码"
            return
        }
        remoteSession = null
        remoteDeviceList.removeAllViews()
        remotePassword.text.clear()
        button.isEnabled = false
        runWorker(network, { PersonaBridge.parseBusiness(PersonaBridge.personaRemoteLogin(base, name, pass)) }) { (ok, error, payload) ->
            button.isEnabled = true
            if (base != serverAddress()) return@runWorker
            val token = payload?.optJSONObject("data")?.optString("token").orEmpty()
            if (!ok || token.isEmpty()) {
                remoteStatus.text = "登录失败：${error ?: "令牌缺失"}"
                return@runWorker
            }
            remoteSession = RemoteSession(base, token)
            remoteStatus.text = "SRP 登录成功：$name"
            refreshRemoteDevices()
        }
    }

    private fun refreshRemoteDevices() {
        val session = remoteSession
        if (session == null || session.base != serverAddress()) {
            remoteStatus.text = "请先登录当前服务器"
            return
        }
        runWorker(network, {
            PersonaBridge.parseBusiness(PersonaBridge.personaRemoteDevices(session.base, session.token))
        }) { (ok, error, payload) ->
            if (remoteSession != session || session.base != serverAddress()) return@runWorker
            remoteDeviceList.removeAllViews()
            val devices = payload?.optJSONObject("data")?.optJSONArray("devices")
            if (!ok || devices == null) {
                remoteStatus.text = "设备清单获取失败：${error ?: "响应格式异常"}"
                return@runWorker
            }
            for (i in 0 until devices.length()) {
                val d = devices.optJSONObject(i) ?: continue
                val row = layoutInflater.inflate(R.layout.credential_row, remoteDeviceList, false)
                row.findViewById<TextView>(R.id.row_name).text = d.optString("device")
                row.findViewById<TextView>(R.id.row_meta).text =
                    "${d.optString("last_ip")} · ${d.optString("last_geo")} · ok=${d.optLong("ok_count")} · fail=${d.optLong("fail_count")}"
                remoteDeviceList.addView(row)
            }
            remoteStatus.text = "设备清单（${devices.length()} 台）"
        }
    }
}
