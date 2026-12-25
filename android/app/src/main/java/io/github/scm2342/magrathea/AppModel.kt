package io.github.scm2342.magrathea

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * The state of the tabs (Home, Network, Admin, Settings): the status of the core and the VPN configuration every 2
 * seconds, the user and the roles every minute. The tabs share it; it stays when the screen rotates.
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
    var running by mutableStateOf(false)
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

    init {
        viewModelScope.launch {
            while (true) {
                load()
                delay(2000)
            }
        }
        viewModelScope.launch {
            var n = 0
            while (true) {
                if (enrolled && (who == null || n % 30 == 0)) loadWho()
                n++
                delay(2000)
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
        viewModelScope.launch {
            switchError = withContext(Dispatchers.IO) {
                try {
                    app.core.disconnect()
                    null
                } catch (e: Exception) {
                    e.message
                }
            }
            if (switchError == null) stopVpn()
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

    /** Read the user again (after the login or the logout). */
    fun refreshWho() {
        tick++
        viewModelScope.launch { loadWho() }
    }

    private suspend fun load() {
        running = app.vpn != null
        app.readKillSwitch()
        app.killSwitch.let { (k, a, b) -> switchesKnown = k; alwaysOn = a; block = b }
        if (!enrolled) return
        withContext(Dispatchers.IO) {
            try {
                status = JSONObject(app.core.status())
                vpn = JSONObject(app.core.vpnConfig())
                error = MagratheaVpnService.lastError
            } catch (e: Exception) {
                error = e.message
            }
        }
        running = app.vpn != null
    }

    private suspend fun loadWho() {
        withContext(Dispatchers.IO) {
            try {
                who = JSONObject(app.core.whoAmI())
            } catch (_: Exception) {
                // No answer (no network, or not connected yet): the last value stays.
            }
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
    }
}
