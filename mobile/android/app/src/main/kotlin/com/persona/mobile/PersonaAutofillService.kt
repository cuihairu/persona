package com.persona.mobile

import android.app.PendingIntent
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import java.util.UUID
import java.util.concurrent.Executors

class PersonaAutofillService : AutofillService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onFillRequest(request: FillRequest, cancellation: CancellationSignal, callback: FillCallback) {
        worker.execute {
            if (cancellation.isCanceled) return@execute
            val response = runCatching { buildResponse(request, cancellation) }.getOrNull()
            if (!cancellation.isCanceled) callback.onSuccess(response)
        }
    }

    private fun buildResponse(request: FillRequest, cancellation: CancellationSignal): FillResponse? {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return null
        val target = AutofillTarget.resolve(this, structure) ?: return null
        if (!PersonaBridge.personaServiceIsUnlocked()) return null
        val (ok, _, envelope) = PersonaBridge.parseBusiness(PersonaBridge.personaCredentialSearch(""))
        val items = envelope?.optJSONArray("data") ?: return null
        if (!ok) return null

        val response = FillResponse.Builder()
        var count = 0
        for (index in 0 until items.length()) {
            if (cancellation.isCanceled) return null
            val item = items.optJSONObject(index) ?: continue
            val url = item.optString("url")
            val id = item.optString("id")
            if (id.isBlank() || !target.accepts(url) || item.optString("credential_type") != "Password") continue
            val presentation = RemoteViews(packageName, R.layout.autofill_dataset).apply {
                setTextViewText(R.id.autofill_dataset_name, item.optString("name"))
                // org.json renders an explicit JSON null username as "null" —
                // keep the dataset meta blank like the list rows do.
                setTextViewText(R.id.autofill_dataset_meta, item.optString("username", "").takeUnless { it == "null" } ?: "")
            }
            val selection = Intent(this, AutofillSelectionActivity::class.java).apply {
                data = Uri.fromParts("persona-fill", UUID.randomUUID().toString(), null)
                putExtra("credential", id)
                putExtra("url", url)
                putExtra("component", target.component)
                putExtra("passwordField", target.password)
                putExtra("usernameField", target.username)
                putExtra("expires", SystemClock.elapsedRealtime() + 60_000L)
            }
            val flags = PendingIntent.FLAG_ONE_SHOT or
                if (android.os.Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            val authentication = PendingIntent.getActivity(this, 0, selection, flags)
            val dataset = Dataset.Builder(presentation)
                .setValue(target.password, null)
                .setAuthentication(authentication.intentSender)
            target.username?.let { dataset.setValue(it, null) }
            response.addDataset(dataset.build())
            if (++count >= 20) break
        }
        return if (count == 0 || !PersonaBridge.personaServiceIsUnlocked()) null else response.build()
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }
}
