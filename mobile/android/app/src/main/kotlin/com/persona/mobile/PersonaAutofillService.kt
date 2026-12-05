package com.persona.mobile

import android.app.assist.AssistStructure
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.Toast

/**
 * System Autofill face (`MOBILE-ANDROID-004`): fills a login page's
 * username/password fields with a chosen vault entry.
 *
 * 约定门禁（the gate is the bridge's own, not a UI promise）:
 * - locked / uninitialized session → no datasets are offered at all (the
 *   decrypting read would be refused anyway; checking first keeps the gate in
 *   one place) and a toast states why;
 * - fill values are minted per request via `persona_credential_data` — the
 *   password crosses the JNI boundary only after the unlock gate passed.
 *
 * Field matching is hint-based (`userName`/`emailAddress`/`password`) with an
 * id/hint-text fallback (user/email/pass substrings) so ordinary login pages
 * without explicit hints still match. Save is not offered (creation happens
 * in the app's own Data tab).
 */
class PersonaAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        // The gate: never enumerate or decrypt while locked.
        val unlocked = runCatching { PersonaBridge.personaServiceIsUnlocked() }.getOrDefault(false)
        if (!unlocked) {
            Toast.makeText(this, "Persona 已锁定：解锁后再使用自动填充", Toast.LENGTH_LONG).show()
            callback.onSuccess(null)
            return
        }

        val nodes = request.fillContexts
            .flatMap { ctx ->
                (0 until ctx.structure.windowNodeCount).map { ctx.structure.getWindowNodeAt(it) }
            }
            .flatMap { walk(it.rootViewNode) }
        // A login page is a page with a password field; the username field is
        // optional (password-only faces still get filled).
        val passwordNode = nodes.firstOrNull {
            it.hints.containsAny(PASSWORD_HINTS) || it.matchingViewKey(PASSWORD_KEYS)
        } ?: run {
            callback.onSuccess(null)
            return
        }
        val usernameNode = nodes.firstOrNull {
            it.hints.containsAny(USER_HINTS) || it.matchingViewKey(USER_KEYS)
        }

        // Candidate entries come from search metadata; each candidate's
        // password is decrypted per request (the bridge's sensitive gate
        // applies; entries that error out or are not Password payloads are
        // skipped, e.g. sealed Critical-tier rows).
        val (ok, error, envelope) =
            PersonaBridge.parseBusiness(PersonaBridge.personaCredentialSearch(""))
        if (!ok) {
            Toast.makeText(this, "Persona 自动填充失败：$error", Toast.LENGTH_LONG).show()
            callback.onSuccess(null)
            return
        }
        val items = envelope?.optJSONArray("data") ?: org.json.JSONArray()
        val response = FillResponse.Builder()
        var offered = 0
        for (i in 0 until items.length()) {
            if (cancellationSignal.isCanceled) return
            val item = items.optJSONObject(i) ?: continue
            val id = item.optString("id")
            val name = item.optString("name")
            val recordUsername = item.optString("username").takeIf { it.isNotBlank() && it != "null" }
            if (id.isEmpty() || name == "null") continue
            val (dok, _, dataEnvelope) =
                PersonaBridge.parseBusiness(PersonaBridge.personaCredentialData(id))
            val payload = dataEnvelope?.optJSONObject("data")?.optJSONObject("Password")
            val password = payload?.optString("password")?.takeIf { it.isNotEmpty() && it != "null" }
            if (!dok || payload == null || password == null) continue
            val email = payload.optString("email").takeIf { it.isNotEmpty() && it != "null" }
            val fillUsername = recordUsername ?: email

            val presentation = RemoteViews(packageName, R.layout.autofill_dataset).apply {
                setTextViewText(R.id.autofill_dataset_name, name)
                setTextViewText(R.id.autofill_dataset_meta, fillUsername ?: "（无用户名）")
            }
            val dataset = Dataset.Builder()
            usernameNode?.let { n ->
                dataset.setValue(n.id, AutofillValue.forText(fillUsername ?: ""), presentation)
            }
            dataset.setValue(passwordNode.id, AutofillValue.forText(password), presentation)
            response.addDataset(dataset.build())
            offered++
        }
        if (offered == 0) {
            callback.onSuccess(null)
            return
        }
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // 保存不在本面（Data tab 的创建表单承担）；安静拒绝
        callback.onSuccess()
    }

    // ---- structure walking helpers ----

    private data class FillableNode(
        val id: AutofillId,
        val hints: List<String>,
        val viewKey: String,
    )

    private fun walk(root: AssistStructure.ViewNode): List<FillableNode> {
        val out = ArrayList<FillableNode>()
        fun visit(n: AssistStructure.ViewNode) {
            val hints = n.autofillHints?.filter { it.isNotEmpty() } ?: emptyList()
            val key = buildString {
                n.idEntry?.let { append(it.lowercase()) }
                n.hint?.let { append(':'); append(it.lowercase()) }
            }
            if (n.visibility == View.VISIBLE &&
                n.className?.contains("EditText") == true &&
                n.autofillId != null &&
                (hints.isNotEmpty() || key.isNotEmpty())
            ) {
                out.add(FillableNode(n.autofillId!!, hints, key))
            }
            for (i in 0 until n.childCount) {
                visit(n.getChildAt(i))
            }
        }
        visit(root)
        return out
    }

    private fun List<String>.containsAny(needles: Array<String>) = any { it in needles }

    private fun FillableNode.matchingViewKey(keys: List<String>) = keys.any { viewKey.contains(it) }

    companion object {
        private val USER_HINTS = arrayOf(
            View.AUTOFILL_HINT_USERNAME,
            View.AUTOFILL_HINT_EMAIL_ADDRESS,
        )
        private val PASSWORD_HINTS = arrayOf(View.AUTOFILL_HINT_PASSWORD)
        private val USER_KEYS = listOf("user", "email", "account", "login")
        private val PASSWORD_KEYS = listOf("pass")
    }
}
