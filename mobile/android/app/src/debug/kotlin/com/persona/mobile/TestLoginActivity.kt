package com.persona.mobile

import android.os.Bundle
import android.widget.EditText
import androidx.appcompat.app.AppCompatActivity

/**
 * Stand-in login page for the autofill acceptance (`MOBILE-ANDROID-004`):
 * ordinary EditTexts with explicit autofill hints, plus a button that calls
 * [requestAutofill] so the walkthrough can trigger the fill dialog
 * deterministically instead of waiting on the system's focus heuristic.
 * It holds no state and talks to no bridge — a pure fill target.
 */
class TestLoginActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_test_login)

        findViewById<android.view.View>(R.id.request_autofill_button).setOnClickListener {
            // 触发点必须是可填充字段（打在按钮上系统不发 fill request）
            val username = findViewById<EditText>(R.id.test_login_username)
            username.requestFocus()
            getSystemService(android.view.autofill.AutofillManager::class.java)
                ?.requestAutofill(username)
        }
    }
}
