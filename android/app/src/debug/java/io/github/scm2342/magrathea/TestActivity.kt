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
                        val text = String(Base64.decode(intent.getStringExtra("join"), Base64.DEFAULT))
                        val fp = JSONObject(app.core.peek(text)).getString("fingerprint")
                        val r = app.core.join(text, intent.getStringExtra("name") ?: "phone", fp)
                        Log.i(KeystorePlatform.TAG, "test: joined $r")
                        // The consent (appops in the test) and the app as the VPN app; as the Connect button does.
                        check(VpnService.prepare(this) == null) { "the VPN is not allowed" }
                        startService(Intent(this, MagratheaVpnService::class.java))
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
}
