package io.github.scm2342.magrathea.spike;

import android.app.Activity;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

// The spike keys (plan 28, ADR-0039): a P-256 signing key in the Android Keystore signs a message as Magrathea
// expects it (SHA-256, ASN.1 ECDSA); an AES key in the Keystore wraps an X25519 key. The test reads the log lines
// and verifies the signature in Go.
public class KeysActivity extends Activity {
    private static final String TAG = "MagratheaKeys";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            g.initialize(new KeyGenParameterSpec.Builder("signing", KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build());
            KeyPair kp = g.generateKeyPair();
            byte[] msg = "magrathea spike keys: a signed request".getBytes("UTF-8");
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(kp.getPrivate());
            s.update(msg);
            byte[] sig = s.sign();
            byte[] spki = kp.getPublic().getEncoded();
            byte[] point = Arrays.copyOfRange(spki, spki.length - 65, spki.length); // the uncompressed point
            KeyInfo info = KeyFactory.getInstance(kp.getPrivate().getAlgorithm(), "AndroidKeyStore")
                    .getKeySpec(kp.getPrivate(), KeyInfo.class);
            Log.i(TAG, "pub=" + b64(point) + " sig=" + b64(sig) + " msg=" + b64(msg));
            Log.i(TAG, "exportable=" + (kp.getPrivate().getEncoded() != null) + " security=" + info.getSecurityLevel());

            KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder("wrap", KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            SecretKey wrap = kg.generateKey();
            byte[] x25519 = new byte[32];
            new SecureRandom().nextBytes(x25519);
            Cipher enc = Cipher.getInstance("AES/GCM/NoPadding");
            enc.init(Cipher.ENCRYPT_MODE, wrap);
            byte[] sealed = enc.doFinal(x25519);
            Cipher dec = Cipher.getInstance("AES/GCM/NoPadding");
            dec.init(Cipher.DECRYPT_MODE, ((KeyStore.SecretKeyEntry) ks.getEntry("wrap", null)).getSecretKey(),
                    new GCMParameterSpec(128, enc.getIV()));
            boolean same = Arrays.equals(x25519, dec.doFinal(sealed));
            Log.i(TAG, "wrap=" + same + " sealed=" + sealed.length + " bytes");
            Log.i(TAG, "done");
        } catch (Exception e) {
            Log.e(TAG, "keys failed", e);
        }
    }

    private static String b64(byte[] b) {
        return Base64.encodeToString(b, Base64.NO_WRAP);
    }
}
