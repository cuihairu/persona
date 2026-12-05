package com.persona.mobile

import android.app.assist.AssistStructure
import android.content.ComponentName
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.service.autofill.Dataset
import android.text.InputType
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.EditText
import android.widget.RemoteViews
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject

/** Android opens this activity only after the user selects a dataset. */
class AutofillSelectionActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        fill()
    }

    @Suppress("DEPRECATION")
    private fun fill(masterPassword: String? = null) {
        val structure = intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        val component = intent.getParcelableExtra<ComponentName>("component")
        val passwordField = intent.getParcelableExtra<AutofillId>("passwordField")
        val usernameField = intent.getParcelableExtra<AutofillId>("usernameField")
        val id = intent.getStringExtra("credential")
        val url = intent.getStringExtra("url")
        val expires = intent.getLongExtra("expires", 0L)
        if (structure == null || id == null || url == null || SystemClock.elapsedRealtime() >= expires) {
            finish()
            return
        }

        Thread {
            val target = runCatching { AutofillTarget.resolve(this, structure) }.getOrNull()
            if (target == null || target.component != component || target.password != passwordField ||
                target.username != usernameField || !target.accepts(url)
            ) {
                runOnUiThread { finish() }
                return@Thread
            }
            val request = JSONObject().put("id", id).put("url", url)
            if (masterPassword != null) request.put("master_password", masterPassword)
            val (ok, _, envelope) = runCatching {
                PersonaBridge.parseBusiness(PersonaBridge.personaCredentialFill(request.toString()))
            }.getOrElse { Triple(false, null, null) }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (SystemClock.elapsedRealtime() >= expires) {
                    finish()
                    return@runOnUiThread
                }
                if (envelope?.optBoolean("reauth_required") == true && masterPassword == null) {
                    askForPassword()
                    return@runOnUiThread
                }
                val data = envelope?.optJSONObject("data")
                val password = data?.optString("password").orEmpty()
                if (ok && password.isNotEmpty()) {
                    val dataset = Dataset.Builder(RemoteViews(packageName, R.layout.autofill_dataset))
                        .setValue(target.password, AutofillValue.forText(password))
                    // org.json stringifies an explicit JSON null as "null" — the
                    // create/update contract stores an empty username as null, so
                    // that literal must count as "no username" here or fill would
                    // type "null" into the login form.
                    val username = data?.optString("username", "").orEmpty()
                    if (username.isNotEmpty() && username != "null") {
                        target.username?.let { dataset.setValue(it, AutofillValue.forText(username)) }
                    }
                    setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build()))
                } else {
                    Toast.makeText(this, "无法填充，请检查保险库状态或重新选择条目", Toast.LENGTH_SHORT).show()
                }
                finish()
            }
        }.start()
    }

    private fun askForPassword() {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO
            isSaveEnabled = false
        }
        AlertDialog.Builder(this)
            .setTitle("验证主密码以填充此条目")
            .setView(input)
            .setNegativeButton(android.R.string.cancel) { _, _ -> finish() }
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val password = input.text.toString()
                input.text.clear()
                fill(password)
            }
            .setOnCancelListener { finish() }
            .show()
    }
}
