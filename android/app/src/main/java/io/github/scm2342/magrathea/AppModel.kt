package io.github.scm2342.magrathea

import android.app.Application
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.scm2342.magrathea.mobile.Mobile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject

/**
 * The state of the tabs (Home, Network, Admin, Settings): the status of the core and the VPN configuration, the user
 * and the roles. The tabs share it; it stays when the screen rotates. [poll] reads them only while the app is on the
 * screen (ANDROID-02, plan 67 R6).
 */
class AppModel(application: Application) : AndroidViewModel(application) {
    private val app get() = getApplication<MagratheaApp>()

    var enrolled by mutableStateOf(app.core.enrolled())
    var status by mutableStateOf<JSONObject?>(null)
        private set
    var vpn by mutableStateOf<JSONObject?>(null)
        private set
    var error by mutableStateOf<String?>(null)
        private set

    /** The VpnService runs (a state of the app: a change shows at once). */
    val running: Boolean get() = app.vpn != null

    /** A start or a stop of the VPN runs (ANDROID-03): the controls wait. */
    val switching: Boolean get() = app.starting || app.stopping

    /** The state of the connection: "Connecting" and "Disconnecting" show at once after the tap (ANDROID-03). */
    val conn: Conn
        get() = when {
            app.stopping -> Conn.DISCONNECTING
            app.starting -> Conn.CONNECTING
            else -> connState(running, status)
        }

    /**
     * ANDROID-04: the texts of the core for the status, made one time for each read on the IO dispatcher (not in each
     * recomposition).
     */
    var notices by mutableStateOf(Notices())
        private set

    /** The user of this device (whoAmI), or null when the server nodes do not answer. */
    var who by mutableStateOf<JSONObject?>(null)
        private set

    /** The switches of Android (release 0.34): read, "Always-on VPN", "Block connections without VPN". */
    var switchesKnown by mutableStateOf(false)
        private set
    var alwaysOn by mutableStateOf(false)
        private set
    var block by mutableStateOf(false)
        private set

    /** A change of the user (the login, the logout): the tabs read the roles again. */
    var tick by mutableIntStateOf(0)
        private set

    /** The time (elapsedRealtime) of the next read of the user; 0: at once. */
    private var nextWho = 0L

    /**
     * The polls (ANDROID-02, plan 67 R6). MainActivity runs it in repeatOnLifecycle(STARTED): it stops when the app
     * goes to the background and starts again on the screen.
     * - The status (local, no server call): every 2 seconds while the VPN runs or changes, every 10 seconds while it
     *   is off; at once when the VPN starts or stops. After an error the interval doubles, up to 1 minute.
     * - The user (whoAmI, a call to a server node): at the start when the last read is older than 1 minute, then every
     *   minute. After an error: 2 seconds, then the interval doubles, up to 1 minute.
     */
    suspend fun poll() {
        coroutineScope {
            pollStatus()
            pollWho()
        }
    }

    private fun CoroutineScope.pollStatus() {
        launch {
            var failed = 0
            while (true) {
                failed = if (load()) 0 else failed + 1
                val base = if (running || switching) STATUS_FAST else STATUS_SLOW
                val wait = if (failed == 0) base else minOf(STATUS_FAST shl minOf(failed, 5), MAX_INTERVAL)
                val was = running
                // A start or a stop of the VPN ends the wait.
                withTimeoutOrNull(wait) { snapshotFlow { running }.first { it != was } }
            }
        }
    }

    private fun CoroutineScope.pollWho() {
        launch {
            var backoff = WHO_RETRY
            while (true) {
                val wait = nextWho - SystemClock.elapsedRealtime()
                if (wait > 0) delay(wait)
                if (!enrolled) {
                    delay(STATUS_FAST)
                    continue
                }
                if (loadWho()) {
                    backoff = WHO_RETRY
                    nextWho = SystemClock.elapsedRealtime() + MAX_INTERVAL
                } else {
                    nextWho = SystemClock.elapsedRealtime() + backoff
                    backoff = minOf(backoff * 2, MAX_INTERVAL)
                }
            }
        }
    }

    /** Read the status now (after Connect, Disconnect or a change). */
    fun refresh() {
        viewModelScope.launch { load() }
    }

    /** The result of the last "Reconnect" (release 0.28). */
    var tunnelNotice by mutableStateOf<String?>(null)

    /** Close the tunnel to the peer: the next packet builds it again, direct or through a relay (release 0.28). */
    fun reconnect(peer: String) {
        viewModelScope.launch {
            tunnelNotice = withContext(Dispatchers.IO) {
                try {
                    "Closed: ${app.core.closeTunnel(peer)}. The tunnel is built again at the next packet."
                } catch (e: Exception) {
                    e.message
                }
            }
            load()
        }
    }

    /** The error of the last "Disconnect" (release 0.33), for example: the device is always on. */
    var switchError by mutableStateOf<String?>(null)

    /**
     * Disconnect (release 0.33, ADR-0066): the core checks the setting connection.user_disconnect, keeps the state,
     * stops Nebula and sends the last report; then [stopVpn] stops the VPN. An error leaves the device connected.
     */
    fun disconnect(stopVpn: () -> Unit) {
        app.stopping = true // the service clears it after the stop
        viewModelScope.launch {
            switchError = withContext(Dispatchers.IO) {
                try {
                    app.core.disconnect()
                    null
                } catch (e: Exception) {
                    e.message
                }
            }
            if (switchError == null) stopVpn() else app.stopping = false
            load()
        }
    }

    /*
     * ANDROID-01: the values that show one time: the TOTP secret of the setup, the new recovery codes, the review of an
     * admin change and its result (for example the QR code of a join token). The model survives a rotation, a change of
     * the dark mode or of the font size; the remember of a screen does not. They are secrets, so they are not in the
     * saved instance state.
     */
    var totpSetup by mutableStateOf<JSONObject?>(null)
    var recoveryCodes by mutableStateOf<List<String>>(emptyList())
    var adminReview by mutableStateOf<JSONObject?>(null)
    var adminVerb by mutableStateOf("")
    var adminResult by mutableStateOf<JSONObject?>(null)

    /** Plan 68 §4.6: the result of the confirmation of this phone at the last login (empty: no text). */
    var loginResult by mutableStateOf("")
        private set

    /** Plan 68 §4.6: the agent renews after the login: "Renewing the network access …" until the warning or the end goes. */
    var renewing by mutableStateOf(false)
        private set
    private var renewingSince = 0L

    /** After Login and LoginIdp (on the IO dispatcher): the result of the confirmation, then the status again. */
    fun afterLogin() {
        loginResult = app.core.loginResult()
        renewing = app.core.loginRenews()
        renewingSince = SystemClock.elapsedRealtime()
        refresh()
    }

    /** Read the user again (after the login or the logout). */
    fun refreshWho() {
        tick++
        viewModelScope.launch { if (loadWho()) nextWho = SystemClock.elapsedRealtime() + MAX_INTERVAL }
    }

    /**
     * Reads the status; false after an error. All calls of the core run on the IO dispatcher (ANDROID-04): the core
     * can hold its lock for up to 15 seconds while the VPN starts.
     */
    private suspend fun load(): Boolean = withContext(Dispatchers.IO) {
        app.readKillSwitch()
        app.killSwitch.let { (k, a, b) -> switchesKnown = k; alwaysOn = a; block = b }
        if (!enrolled) return@withContext true
        try {
            val raw = app.core.status()
            status = JSONObject(raw)
            vpn = JSONObject(app.core.vpnConfig())
            notices = Notices.of(raw)
            // The renewal is done when the network access is not in the warning or ended; after 2 minutes without it,
            // the card shows "Log in" again.
            if (renewing && (!notices.access.urgent || SystemClock.elapsedRealtime() - renewingSince > RENEWING_MAX)) {
                renewing = false
            }
            error = MagratheaVpnService.lastError
            true
        } catch (e: Exception) {
            error = e.message
            false
        }
    }

    /** Reads the user; false when no server node answered (the last value stays). */
    private suspend fun loadWho(): Boolean = withContext(Dispatchers.IO) {
        try {
            who = JSONObject(app.core.whoAmI())
            true
        } catch (_: Exception) {
            false
        }
    }

    /** The roles of the user. */
    val roles: List<String> get() = who?.list("roles") ?: emptyList()

    /**
     * The Admin tab shows for the roles owner, admin and approver (they decide the devices and the change sets).
     * Ease of use, not a control: the server nodes check the roles, the risk and the step-up of each change.
     */
    val admin: Boolean get() = roles.any { it in ADMIN_ROLES }

    companion object {
        val ADMIN_ROLES = setOf("owner", "admin", "approver")
        private const val STATUS_FAST = 2_000L
        private const val STATUS_SLOW = 10_000L
        private const val WHO_RETRY = 2_000L
        private const val MAX_INTERVAL = 60_000L
        private const val RENEWING_MAX = 120_000L
    }
}

/**
 * The texts of the core for one status (each one empty: none); connects: the lines of "New tunnels"; access: the
 * network access (plan 68); disconnect: the sentence for the question before "Disconnect".
 */
class Notices(
    val state: String = "",
    val update: String = "",
    val overlap: String = "",
    val documents: String = "",
    val restrictions: String = "",
    val debug: String = "",
    val access: NetworkAccess = NetworkAccess(),
    val disconnect: String = "",
    val connects: List<String> = emptyList(),
) {
    companion object {
        fun of(raw: String) = Notices(
            state = Mobile.stateNotice(raw),
            update = Mobile.updateNotices(raw),
            overlap = Mobile.overlapNotices(raw),
            documents = Mobile.documentNotices(raw),
            restrictions = Mobile.restrictionNotices(raw), // plan 79 section 4.10
            debug = Mobile.debugNotices(raw),
            access = NetworkAccess.of(raw), // plan 68 §4.5
            disconnect = Mobile.disconnectNote(raw), // plan 68 §4.6
            connects = Mobile.connectLines(raw).lines().filter { it.isNotEmpty() },
        )
    }
}
