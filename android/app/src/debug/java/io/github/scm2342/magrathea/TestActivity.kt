package io.github.scm2342.magrathea

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Base64
import android.util.Log
import org.json.JSONObject

/**
 * The emulator test (debug build only): `am start -n …/.TestActivity --es mode join --es join <base64> --es name
 * phone` joins with the fingerprint of the join text and starts the VPN; `--es mode status` logs the status.
 * The results are log lines "test: …" (tag Magrathea).
 */
class TestActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as MagratheaApp
        val mode = intent.getStringExtra("mode")
        Thread {
            try {
                when (mode) {
                    "join" -> {
                        // Plan 40 step d: the guided onboarding of the core (the engine of internal/onboard), with
                        // the answers of the test: the name (the default), the confirmation.
                        val text = String(Base64.decode(intent.getStringExtra("join"), Base64.DEFAULT))
                        app.core.onboardStart(text, intent.getStringExtra("name") ?: "phone")
                        var seq = 0L
                        var r: JSONObject? = null
                        while (r == null) {
                            val st = JSONObject(app.core.onboardWait(seq, 20000))
                            seq = st.optLong("seq")
                            if (st.optBoolean("done")) {
                                if (st.optString("error").isNotEmpty()) throw Exception(st.optString("error"))
                                r = st.getJSONObject("result")
                                break
                            }
                            val q = st.optJSONObject("question") ?: continue
                            val answer = when (q.getString("step")) {
                                "name" -> ""
                                "confirm" -> "yes"
                                else -> throw Exception("an unexpected question: $q")
                            }
                            app.core.onboardAnswer(q.getLong("id"), answer)
                        }
                        Log.i(KeystorePlatform.TAG, "test: joined $r")
                        // The consent (appops in the test) and the app as the VPN app; as the Connect button does.
                        check(VpnService.prepare(this) == null) { "the VPN is not allowed" }
                        startService(Intent(this, MagratheaVpnService::class.java))
                    }
                    "login" -> {
                        // Plan 46 §5.2: the credentials of the owner (password, TOTP) and the login with a recovery code.
                        val password = intent.getStringExtra("password") ?: "a long password of alice"
                        val secret = JSONObject(app.core.newTOTP()).getString("secret")
                        val codes = org.json.JSONArray(app.core.setCredentials("setup", password, totp(secret)))
                        app.core.login(password, "", codes.getString(0))
                        Log.i(KeystorePlatform.TAG, "test: logged in")
                    }
                    "status" -> Log.i(KeystorePlatform.TAG, "test: status ${app.core.status()}")
                    "vpn" -> Log.i(KeystorePlatform.TAG, "test: vpn ${app.core.vpnConfig()}")
                    else -> Log.e(KeystorePlatform.TAG, "test: unknown mode $mode")
                }
            } catch (e: Exception) {
                Log.e(KeystorePlatform.TAG, "test: failed ${e.message}", e)
            }
            finish()
        }.start()
    }

    /** The TOTP code of the base32 secret now (RFC 6238: HMAC-SHA1, 30 s, 6 digits; as internal/credential). */
    private fun totp(secret: String): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val bits = StringBuilder()
        for (c in secret.trimEnd('=').uppercase()) bits.append(Integer.toBinaryString(alphabet.indexOf(c)).padStart(5, '0'))
        val key = ByteArray(bits.length / 8) { i -> bits.substring(i * 8, i * 8 + 8).toInt(2).toByte() }
        val step = java.nio.ByteBuffer.allocate(8).putLong(System.currentTimeMillis() / 1000 / 30).array()
        val mac = javax.crypto.Mac.getInstance("HmacSHA1")
        mac.init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA1"))
        val h = mac.doFinal(step)
        val o = h[h.size - 1].toInt() and 0x0f
        val v = ((h[o].toInt() and 0x7f) shl 24) or ((h[o + 1].toInt() and 0xff) shl 16) or
            ((h[o + 2].toInt() and 0xff) shl 8) or (h[o + 3].toInt() and 0xff)
        return "%06d".format(v % 1000000)
    }
}
