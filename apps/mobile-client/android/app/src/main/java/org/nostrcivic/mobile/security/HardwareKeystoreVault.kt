package org.nostrcivic.mobile.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

sealed class UnsealResult {
    object Missing : UnsealResult()
    data class Ok(val value: String) : UnsealResult()
    object Corrupt : UnsealResult()
}

interface VaultPreferencesStore {
    fun getString(key: String, default: String? = null): String?
    fun getBoolean(key: String, default: Boolean = false): Boolean
    fun getStringSet(key: String): Set<String>?
    fun putString(key: String, value: String)
    fun putBoolean(key: String, value: Boolean)
    fun putBooleanSync(key: String, value: Boolean): Boolean
    fun putStringSet(key: String, values: Set<String>)
    fun putSealedSecret(key: String, plainText: String): Boolean
    fun getUnsealedSecret(key: String): String?
    fun getUnsealedSecretResult(key: String): UnsealResult =
        when (val v = getUnsealedSecret(key)) {
            null -> UnsealResult.Missing
            else -> UnsealResult.Ok(v)
        }
    fun remove(key: String)
    fun wipeAllSync(): Boolean
}

class InMemoryVaultPreferencesStore : VaultPreferencesStore {
    private val map = LinkedHashMap<String, Any>()
    private val corruptKeys = HashSet<String>()
    fun markSealedCorrupt(key: String) {
        map["__sealed:$key"] = "CORRUPT"
        corruptKeys.add(key)
    }
    override fun getString(key: String, default: String?): String? = map[key] as? String ?: default
    override fun getBoolean(key: String, default: Boolean): Boolean = map[key] as? Boolean ?: default
    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String): Set<String>? = (map[key] as? Set<String>)?.toSet()
    override fun putString(key: String, value: String) { map[key] = value }
    override fun putBoolean(key: String, value: Boolean) { map[key] = value }
    override fun putBooleanSync(key: String, value: Boolean): Boolean { map[key] = value; return true }
    override fun putStringSet(key: String, values: Set<String>) { map[key] = values.toSet() }
    override fun putSealedSecret(key: String, plainText: String): Boolean {
        corruptKeys.remove(key)
        map["__sealed:$key"] = plainText
        return true
    }
    override fun getUnsealedSecret(key: String): String? =
        if (key in corruptKeys) null else map["__sealed:$key"] as? String
    override fun getUnsealedSecretResult(key: String): UnsealResult = when {
        key in corruptKeys -> UnsealResult.Corrupt
        !map.containsKey("__sealed:$key") -> UnsealResult.Missing
        else -> (map["__sealed:$key"] as? String)?.let { UnsealResult.Ok(it) } ?: UnsealResult.Corrupt
    }
    override fun remove(key: String) {
        corruptKeys.remove(key)
        map.remove(key)
        map.remove("__sealed:$key")
    }
    override fun wipeAllSync(): Boolean {
        corruptKeys.clear()
        map.clear()
        return true
    }
}

/**
 * Android Keystore AES-256-GCM sealed vault wrapper + synchronous SharedPreferences barrier (`commit()`).
 * Zero unsalted PIN digests — dual-PIN verification lives strictly inside Rust Argon2id `DualVaultStore`.
 */
class HardwareKeystoreVault(context: Context) : VaultPreferencesStore {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    companion object {
        private const val PREFS_NAME = "sion_horizon_vault_v2"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "org.sira.sion.vault_master_key_v2"
        const val BIOMETRIC_KEY_ALIAS = "org.sira.sion.biometric_unlock_key_v1"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
    }

    private fun ensureKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        gen.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return gen.generateKey()
    }

    fun sealSecret(plainText: String): String {
        val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, ensureKey())
        val ct = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        val ivB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
        val ctB64 = Base64.encodeToString(ct, Base64.NO_WRAP)
        return "$ivB64:$ctB64"
    }

    fun unsealSecret(sealed: String): String? {
        return try {
            val parts = sealed.split(':', limit = 2)
            if (parts.size != 2) return null
            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val ct = Base64.decode(parts[1], Base64.NO_WRAP)
            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, ensureKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    override fun getString(key: String, default: String?): String? = prefs.getString(key, default)
    override fun getBoolean(key: String, default: Boolean): Boolean = prefs.getBoolean(key, default)
    override fun getStringSet(key: String): Set<String>? = prefs.getStringSet(key, null)?.toSet()
    override fun putString(key: String, value: String) { prefs.edit().putString(key, value).apply() }
    override fun putBoolean(key: String, value: Boolean) { prefs.edit().putBoolean(key, value).apply() }
    override fun putBooleanSync(key: String, value: Boolean): Boolean =
        prefs.edit().putBoolean(key, value).commit()
    override fun putStringSet(key: String, values: Set<String>) { prefs.edit().putStringSet(key, values.toSet()).apply() }

    override fun putSealedSecret(key: String, plainText: String): Boolean {
        return try {
            val sealed = sealSecret(plainText)
            prefs.edit().putString("__sealed:$key", sealed).commit()
        } catch (_: Exception) {
            false
        }
    }

    override fun getUnsealedSecret(key: String): String? =
        (getUnsealedSecretResult(key) as? UnsealResult.Ok)?.value

    override fun getUnsealedSecretResult(key: String): UnsealResult {
        val prefKey = "__sealed:$key"
        if (!prefs.contains(prefKey)) return UnsealResult.Missing
        val sealed = prefs.getString(prefKey, null) ?: return UnsealResult.Corrupt
        return unsealSecret(sealed)?.let { UnsealResult.Ok(it) } ?: UnsealResult.Corrupt
    }

    override fun remove(key: String) {
        prefs.edit().remove(key).remove("__sealed:$key").commit()
    }

    override fun wipeAllSync(): Boolean {
        val cleared = prefs.edit().clear().commit()
        val keyDeleted = try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
            if (ks.containsAlias(BIOMETRIC_KEY_ALIAS)) {
                ks.deleteEntry(BIOMETRIC_KEY_ALIAS)
            }
            true
        } catch (_: Exception) {
            false
        }
        return cleared && keyDeleted
    }
}
