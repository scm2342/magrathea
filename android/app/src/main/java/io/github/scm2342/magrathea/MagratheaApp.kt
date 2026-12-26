package io.github.scm2342.magrathea

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.github.scm2342.magrathea.mobile.Core
import io.github.scm2342.magrathea.mobile.Mobile
import java.io.File

/** The process of the app: one Go core (plan 08: the VpnService and the UI share it). */
class MagratheaApp : Application() {
    lateinit var core: Core
        private set

    /** The running VpnService, or null. A state of Compose: the screens show a start or a stop at once. */
    var vpn by mutableStateOf<MagratheaVpnService?>(null)

    /**
     * ANDROID-03 (plan 67 R2): a start or a stop of the VPN runs. The start can renew the certificate first (up to 15
     * seconds), the stop sends the last report: the screens show "Connecting" or "Disconnecting" at once.
     */
    var starting by mutableStateOf(false)
    var stopping by mutableStateOf(false)

    /**
     * Release 0.34: Android started the VPN ("Always-on VPN"), but this phone has not joined a network. With "Block
     * connections without VPN", the other apps have no internet until the join; the join screen says it.
     */
    var startedWithoutNetwork by mutableStateOf(false)

    private val prefs by lazy { getSharedPreferences("killswitch", MODE_PRIVATE) }

    /** The switches of Android at the last read (release 0.34): known, Always-on VPN, Block connections without VPN. */
    val killSwitch: Triple<Boolean, Boolean, Boolean>
        get() = Triple(prefs.getBoolean("known", false), prefs.getBoolean("alwaysOn", false), prefs.getBoolean("block", false))

    /** Read the switches of Android from the running VPN; they stay for the time without the VPN. */
    fun readKillSwitch() {
        val v = vpn ?: return
        val (known, alwaysOn, block) = killSwitch
        val a = v.isAlwaysOn
        val b = v.isLockdownEnabled
        if (!known || a != alwaysOn || b != block) {
            prefs.edit().putBoolean("known", true).putBoolean("alwaysOn", a).putBoolean("block", b).apply()
        }
        core.setKillSwitch(a, b) // release 0.35: the posture report to the admins
    }

    override fun onCreate() {
        super.onCreate()
        // Go on Android has no local time zone: without the zone of the phone, the texts of the core show UTC.
        setTimeZone()
        core = Core(File(filesDir, "magrathea").path, KeystorePlatform(this) { vpn?.rebuild() })
        val (known, alwaysOn, block) = killSwitch
        if (known) core.setKillSwitch(alwaysOn, block) // release 0.35: the last read, until the VPN runs
        watchPowerSave()
        watchTimeZone()
    }

    /** The time zone of the phone for the core; an unknown zone keeps the current one. */
    private fun setTimeZone() {
        try {
            Mobile.setTimeZone(java.util.TimeZone.getDefault().id)
        } catch (_: Exception) {
        }
    }

    /**
     * Plan 68 (USE-08): a new time zone of the phone goes to the core at once, so that the times in its texts (the end
     * of the network access) are the local time of the phone.
     */
    private fun watchTimeZone() {
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(context: android.content.Context, intent: android.content.Intent) {
                setTimeZone()
            }
        }
        androidx.core.content.ContextCompat.registerReceiver(this, receiver,
            android.content.IntentFilter(android.content.Intent.ACTION_TIMEZONE_CHANGED),
            androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    /** Release 0.53 (plan 65 §3.4): no report of the reporting grant while the battery saver is on. */
    private fun watchPowerSave() {
        val pm = getSystemService(android.os.PowerManager::class.java) ?: return
        core.setPowerSave(pm.isPowerSaveMode)
        val receiver = object : android.content.BroadcastReceiver() {
            override fun onReceive(context: android.content.Context, intent: android.content.Intent) {
                core.setPowerSave(pm.isPowerSaveMode)
            }
        }
        androidx.core.content.ContextCompat.registerReceiver(this, receiver,
            android.content.IntentFilter(android.os.PowerManager.ACTION_POWER_SAVE_MODE_CHANGED),
            androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED)
    }
}
