package com.persona.mobile

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import android.security.keystore.KeyPermanentlyInvalidatedException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties

/** Hardware-backed wrapping for the vault key. Plaintext key bytes stay in direct native buffers. */
class AndroidBiometricVault(private val activity: FragmentActivity) {
    private val preferences = activity.getSharedPreferences("biometric-vault", 0)
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    val isEnabled: Boolean
        get() = preferences.contains(CIPHERTEXT) && preferences.contains(IV)

    fun canAuthenticate(): Boolean = BiometricManager.from(activity)
        .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun newEncryptCipher(): Cipher {
        val key = (keyStore.getKey(KEY_ALIAS, null) as? SecretKey) ?: createKey()
        return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    fun newDecryptCipher(): Cipher {
        try {
            val iv = preferences.getString(IV, null)?.let { android.util.Base64.decode(it, android.util.Base64.NO_WRAP) }
                ?: error("未找到生物识别密钥，请使用主密码解锁")
            val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey ?: run {
                disable()
                error("设备生物识别密钥不可用，请使用主密码解锁")
            }
            return Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        } catch (error: KeyPermanentlyInvalidatedException) {
            disable()
            throw IllegalStateException("生物识别凭据已更改，请使用主密码解锁并重新启用", error)
        }
    }

    fun authenticate(cipher: Cipher, title: String, completed: (Result<Cipher>) -> Unit) {
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticatedCipher = result.cryptoObject?.cipher
                    if (authenticatedCipher == null) completed(Result.failure(IllegalStateException("系统认证未返回密钥操作")))
                    else completed(Result.success(authenticatedCipher))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    completed(Result.failure(IllegalStateException(errString.toString())))
                }
            },
        )
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle("Persona 不保存生物特征，只用系统硬件密钥保护保险库主密钥")
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build(),
            BiometricPrompt.CryptoObject(cipher),
        )
    }

    fun saveWrappedKey(iv: ByteArray, ciphertext: ByteArray) {
        preferences.edit()
            .putString(IV, android.util.Base64.encodeToString(iv, android.util.Base64.NO_WRAP))
            .putString(CIPHERTEXT, android.util.Base64.encodeToString(ciphertext, android.util.Base64.NO_WRAP))
            .apply()
    }

    fun wrappedKey(): ByteArray = preferences.getString(CIPHERTEXT, null)
        ?.let { android.util.Base64.decode(it, android.util.Base64.NO_WRAP) }
        ?: error("未找到生物识别密钥，请使用主密码解锁")

    fun disable() {
        preferences.edit().clear().apply()
        keyStore.deleteEntry(KEY_ALIAS)
    }

    private fun createKey(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    companion object {
        private const val KEY_ALIAS = "persona-vault-master-key-wrap-v1"
        private const val IV = "iv"
        private const val CIPHERTEXT = "ciphertext"
    }
}
