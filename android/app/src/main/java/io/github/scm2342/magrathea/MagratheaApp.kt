package io.github.scm2342.magrathea

import android.app.Application
import io.github.scm2342.magrathea.mobile.Core
import java.io.File

/** The process of the app: one Go core (plan 08: the VpnService and the UI share it). */
class MagratheaApp : Application() {
    lateinit var core: Core
        private set

    /** The running VpnService, or null. */
    @Volatile
    var vpn: MagratheaVpnService? = null

    override fun onCreate() {
        super.onCreate()
        core = Core(File(filesDir, "magrathea").path, KeystorePlatform(this) { vpn?.rebuild() })
    }
}
