package io.github.scm2342.magrathea

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import io.github.scm2342.magrathea.mobile.Platform
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The Android part of the Go core (plan 28, question 126): the P-256 signing keys in the Android Keystore
 * (StrongBox when the phone has it), the AES key that seals the Nebula key, and logcat.
 */
class KeystorePlatform(private val context: Context, private val onChanged: () -> Unit) : Platform {
    private val ks: KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    override fun newSigningKey(alias: String): ByteArray {
        fun make(strongBox: Boolean) = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).run {
            initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setIsStrongBoxBacked(strongBox)
                    .build()
            )
            generateKeyPair()
        }
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val kp = try {
            make(strongBox)
        } catch (e: StrongBoxUnavailableException) {
            make(false)
        }
        // The SubjectPublicKeyInfo of a P-256 key ends with the uncompressed point (65 bytes; spike keys).
        val spki = kp.public.encoded
        return spki.copyOfRange(spki.size - 65, spki.size)
    }

    override fun sign(alias: String, msg: ByteArray): ByteArray {
        val key = ks.getKey(alias, null) as? PrivateKey ?: error("no Keystore key $alias")
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(msg)
            sign()
        }
    }

    override fun deleteKey(alias: String) {
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }

    private fun wrapKey(): SecretKey {
        (ks.getKey(WRAP, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
            init(
                KeyGenParameterSpec.Builder(WRAP, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            )
            generateKey()
        }
    }

    /** The IV (12 bytes), then the ciphertext with the GCM tag. */
    override fun seal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance(GCM)
        c.init(Cipher.ENCRYPT_MODE, wrapKey())
        return c.iv + c.doFinal(plain)
    }

    override fun open(sealed: ByteArray): ByteArray {
        require(sealed.size > IV) { "sealed data too short" }
        val c = Cipher.getInstance(GCM)
        c.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, sealed, 0, IV))
        return c.doFinal(sealed, IV, sealed.size - IV)
    }

    override fun log(priority: Long, msg: String) {
        Log.println(priority.toInt(), TAG, msg)
    }

    override fun changed() = onChanged()

    companion object {
        const val TAG = "Magrathea"
        private const val KEYSTORE = "AndroidKeyStore"
        private const val WRAP = "magrathea-wrap"
        private const val GCM = "AES/GCM/NoPadding"
        private const val IV = 12
    }
}
