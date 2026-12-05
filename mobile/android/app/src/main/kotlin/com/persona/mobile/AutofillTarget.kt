package com.persona.mobile

import android.app.assist.AssistStructure
import android.content.ComponentName
import android.content.Context
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import android.os.Build
import android.view.View
import android.view.autofill.AutofillId
import java.net.URI
import java.util.Locale

/** Identifies the currently focused login form and the domains its app is verified to handle. */
internal data class AutofillTarget(
    val component: ComponentName,
    val username: AutofillId?,
    val password: AutofillId,
    val hosts: Set<String>,
) {
    fun accepts(url: String): Boolean {
        val uri = runCatching { URI(url) }.getOrNull() ?: return false
        return uri.scheme.equals("https", ignoreCase = true) && uri.userInfo == null &&
            (uri.port == -1 || uri.port == 443) && uri.host?.lowercase(Locale.ROOT) in hosts
    }

    companion object {
        fun resolve(context: Context, structure: AssistStructure): AutofillTarget? {
            val component = structure.activityComponent ?: return null
            val windows = (0 until structure.windowNodeCount).map { index ->
                mutableListOf<Field>().apply {
                    collect(structure.getWindowNodeAt(index).rootViewNode, null, false, this)
                }
            }
            val focusedWindow = windows.singleOrNull { fields -> fields.any { it.focused } } ?: return null
            val focused = focusedWindow.singleOrNull { it.focused } ?: return null
            val form = focusedWindow.filter { it.origin == focused.origin }
            val password = form.singleOrNull { it.password } ?: return null
            val username = form.singleOrNull { !it.password }
            val hosts = verifiedHosts(context, component)
            val allowed = when (val origin = focused.origin) {
                null -> hosts
                else -> hosts.intersect(setOf(origin))
            }
            if (allowed.isEmpty()) return null
            return AutofillTarget(component, username?.id, password.id, allowed)
        }

        private fun verifiedHosts(context: Context, component: ComponentName): Set<String> {
            // The local fixture exists only in debug builds.
            if (BuildConfig.DEBUG && component.packageName == context.packageName &&
                component.className == "com.persona.mobile.TestLoginActivity"
            ) {
                return setOf("persona-autofill.test")
            }
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return emptySet()
            val manager = context.getSystemService(DomainVerificationManager::class.java)
                ?: return emptySet()
            val state = runCatching { manager.getDomainVerificationUserState(component.packageName) }
                .getOrNull() ?: return emptySet()
            if (!state.isLinkHandlingAllowed) return emptySet()
            return state.hostToStateMap
                .filterValues { it == DomainVerificationUserState.DOMAIN_STATE_VERIFIED }
                .keys.map { it.lowercase(Locale.ROOT) }.toSet()
        }

        private data class Field(val id: AutofillId, val password: Boolean, val focused: Boolean, val origin: String?)

        private fun collect(
            node: AssistStructure.ViewNode,
            inheritedOrigin: String?,
            insideWebView: Boolean,
            fields: MutableList<Field>,
        ) {
            if (node.visibility != View.VISIBLE) return
            val domain = node.webDomain
            val web = insideWebView || domain != null || node.className?.contains("WebView") == true
            val origin = if (domain != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && node.webScheme == "https") {
                    domain.lowercase(Locale.ROOT)
                } else {
                    "" // Do not reinterpret a non-HTTPS page as a native form.
                }
            } else inheritedOrigin
            val hints = node.autofillHints.orEmpty().map { it.lowercase(Locale.ROOT) }
            val password = View.AUTOFILL_HINT_PASSWORD in hints || "current-password" in hints
            val username = View.AUTOFILL_HINT_USERNAME in hints || View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase(Locale.ROOT) in hints
            val id = node.autofillId
            if ((!web || !origin.isNullOrEmpty()) && node.autofillType == View.AUTOFILL_TYPE_TEXT &&
                id != null && (password || username)
            ) {
                fields += Field(id, password, node.isFocused, origin)
            }
            for (index in 0 until node.childCount) {
                collect(node.getChildAt(index), origin, web, fields)
            }
        }
    }
}
