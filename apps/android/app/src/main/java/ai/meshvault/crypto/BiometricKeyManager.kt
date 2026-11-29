package ai.meshvault.crypto

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed StrongBox/TEE Keystore wrapper for biometric vault unlock.
 * Master password bytes are encrypted with AES-256-GCM bound to user biometric authentication.
 */
class BiometricKeyManager(private val context: Context) {

    private val alias = "meshvault_biometric_master_wrap_v1"
    private val prefs = context.getSharedPreferences("mv_biometric_prefs", Context.MODE_PRIVATE)

    fun hasWrappedSecret(): Boolean =
        prefs.contains("wrapped_ct") && prefs.contains("wrapped_iv")

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }

        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        ) {
            builder.setIsStrongBoxBacked(true)
        }

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(builder.build())
        return kg.generateKey()
    }

    fun enrollBiometricUnlock(
        activity: FragmentActivity,
        masterPassword: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val c = result.cryptoObject?.cipher ?: run {
                        onError("Missing authenticated cipher")
                        return
                    }
                    val ct = c.doFinal(masterPassword.toByteArray(Charsets.UTF_8))
                    prefs.edit()
                        .putString("wrapped_ct", Base64.encodeToString(ct, Base64.NO_WRAP))
                        .putString("wrapped_iv", Base64.encodeToString(c.iv, Base64.NO_WRAP))
                        .apply()
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enable Biometric Unlock")
            .setSubtitle("Bind hardware StrongBox key to MeshVault")
            .setNegativeButtonText("Cancel")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun authenticateAndUnwrap(
        activity: FragmentActivity,
        onSuccess: (String) -> Unit,
        onError: (String) -> Unit
    ) {
        val ctB64 = prefs.getString("wrapped_ct", null)
        val ivB64 = prefs.getString("wrapped_iv", null)
        if (ctB64 == null || ivB64 == null) {
            onError("Biometric unlock not enrolled")
            return
        }

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val spec = GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP))
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), spec)

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val c = result.cryptoObject?.cipher ?: run {
                        onError("Missing authenticated cipher")
                        return
                    }
                    val plain = c.doFinal(Base64.decode(ctB64, Base64.NO_WRAP))
                    onSuccess(String(plain, Charsets.UTF_8))
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            }
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock MeshVault")
            .setSubtitle("Authenticate to decrypt vault keys")
            .setNegativeButtonText("Use Master Password")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
