package com.persona.mobile

/**
 * JNI bridge for libpersona_mobile.so: the native symbols live on the Rust
 * side in `mobile/rust/src/jni_android.rs`
 * (Java_com_persona_mobile_PersonaBridge_*), sharing the same C ABI bridge
 * semantics as iOS / HarmonyOS.
 *
 * Out parameter convention: everything except [personaInit]/[personaServiceIsUnlocked]
 * is a JSON string `{"success":bool,"error":string|null}`, parsed with org.json.
 *
 * Null safety (fix confirmed during the 2026-10-03 walkthrough): any failure at
 * the JNI layer (including the extreme path before catch_unwind absorbs a Rust
 * panic, and the degraded layer for a corrupted JVM) may return null, so the
 * Kotlin side declares everything nullable and [parseResult] checks for null
 * first — null is not a parseable result, so treat it as failure rather than
 * letting a NullPointerException blow up the first screen.
 */
object PersonaBridge {
    init {
        System.loadLibrary("persona_mobile")
    }

    /** 0 = success */
    external fun personaInit(): Int

    /** May be null when the runtime has not started / a JVM exception occurred (the display layer falls back to "unknown") */
    external fun personaVersion(): String?

    /** Open vault -> migrate -> create the account or authenticate on first run (success means unlocked) */
    external fun personaServiceInit(dbPath: String, masterPassword: String): String?

    /** Unlock an existing session with the master password */
    external fun personaServiceUnlock(masterPassword: String): String?

    /** Open an existing vault without authenticating it; biometric unlock must follow. */
    external fun personaServiceInitLocked(dbPath: String): String?

    /** Write the verified vault key into a native direct buffer, never a JVM byte array. */
    external fun personaServiceDeriveMasterKeyForBiometric(masterPassword: String, output: java.nio.ByteBuffer): String?

    /** Unlock an initialized locked service from a native direct buffer. */
    external fun personaServiceUnlockWithMasterKey(key: java.nio.ByteBuffer): String?

    external fun personaServiceLock(): String?

    external fun personaServiceIsUnlocked(): Boolean

    external fun personaShutdown(): String?

    // ---- Business FFI (the business layer, out envelope {"ok":bool,"error"?,"data"?} —
    // a different key name from the lifecycle layer's success above, so parse it with
    // parseBusiness) ----

    /** Full-text credential search (metadata only, payloads are not decrypted; empty string = all). May be null (both JVM layers down) */
    external fun personaCredentialSearch(query: String): String?

    /** Entry creation (`MOBILE-ANDROID-001`): payload = credential JSON without
     * identity_id — the native side resolves the owning identity itself (first
     * identity, or a provisioned default persona). Business envelope, parse
     * with parseBusiness; the data value is the created credential (metadata). */
    external fun personaCredentialCreate(payload: String): String?

    /** Metadata edit (`MOBILE-ANDROID-002`): payload = `{"credential_id", ...}`
     * patch — only provided fields change, empty string clears url/username/
     * notes (desktop contract). Business envelope, parse with parseBusiness. */
    external fun personaCredentialUpdate(payload: String): String?

    /** Decrypted credential payload (`MOBILE-ANDROID-004`): credential_id is
     * the row UUID; data is the externally tagged CredentialData
     * (`{"Password":{...}}`). Locked sessions and sealed Critical-tier rows
     * return the error envelope — the autofill face refuses on either. */
    external fun personaCredentialData(credentialId: String): String?
    external fun personaCredentialFill(payload: String): String?

    /** Password generator (`MOBILE-ANDROID-003`): payload = the shared
     * generator options JSON (all fields optional, core defaults 16 chars all
     * sets). Business envelope, parse with parseBusiness; data.passwords is
     * the generated list. */
    external fun personaGeneratePassword(payload: String): String?

    // ---- Remote auth FFI (business envelope, parse with parseBusiness) — the
    // mobile side of the server's login-awareness surface: `deviceName` is the
    // fingerprint the server ledger keys on, so the default should identify
    // this phone (e.g. "android-<model>"). ----

    /** Bootstrap SRP registration (needs the server's bootstrap Bearer); the password chosen here is the login password */
    external fun personaRemoteRegisterDevice(
        baseUrl: String,
        bearer: String,
        deviceName: String,
        password: String,
    ): String?

    /** SRP login: reports this device's fingerprint to the server ledger and returns the short-lived Bearer token */
    external fun personaRemoteLogin(baseUrl: String, deviceName: String, password: String): String?

    /** Login-awareness device registry (server JSON passed through verbatim inside data) */
    external fun personaRemoteDevices(baseUrl: String, token: String): String?

    /** Lightweight unwrap of the business envelope: returns (ok, error, the whole response object); null / non-JSON always lands in the failure arm */
    fun parseBusiness(json: String?): Triple<Boolean, String?, org.json.JSONObject?> {
        if (json == null) return Triple(false, "Native bridge returned null", null)
        return runCatching {
            val obj = org.json.JSONObject(json)
            Triple(obj.optBoolean("ok"), obj.optString("error", "").ifEmpty { null }, obj)
        }.getOrElse { Triple(false, "Unexpected native response", null) }
    }

    /** Lightweight unwrap of a JSON out parameter: null / non-JSON / non-object always land in the failure arm, with no exception thrown */
    fun parseResult(json: String?): Pair<Boolean, String?> {
        if (json == null) return false to "Native bridge returned null"
        return runCatching {
            val obj = org.json.JSONObject(json)
            obj.optBoolean("success") to obj.optString("error", "").ifEmpty { null }
        }.getOrElse { false to "Unexpected native response" }
    }
}
