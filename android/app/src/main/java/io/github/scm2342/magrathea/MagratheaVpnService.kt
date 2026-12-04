package io.github.scm2342.magrathea

import android.content.Intent
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.util.Log
import org.json.JSONObject
import java.net.InetAddress

/**
 * The VPN (plan 28): the TUN from VPNConfig of the core; Nebula and the agent loop run in the core. The app is
 * outside its own VPN (spike exit-node): the Nebula UDP socket and the API calls use the underlay.
 */
class MagratheaVpnService : VpnService() {
    private val app get() = application as MagratheaApp
    private var running = false
    private var callback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        // Release 0.34: Android starts the VPN also before a join ("Always-on VPN", for example after "Clear storage":
        // the settings of Android stay). Without a network there is no VPN; the join screen explains the blocked traffic.
        if (!app.core.enrolled()) {
            Log.w(KeystorePlatform.TAG, "the VPN was started, but this device has not joined a network")
            app.startedWithoutNetwork = true
            stopSelf()
            return START_NOT_STICKY
        }
        // Not on the main thread: the start can renew the certificate first (up to 15 s, the core), and the main
        // thread must stay free (bug report of 2026-12-01).
        Thread {
            try {
                startVpn()
            } catch (e: Exception) {
                Log.e(KeystorePlatform.TAG, "the VPN did not start", e)
                lastError = e.message
                stopSelf()
            }
        }.start()
        return START_STICKY
    }

    @Synchronized
    private fun startVpn() {
        if (running) return
        check(app.core.enrolled()) { "this device has not joined a network" }
        val fd = establish()
        app.core.start(fd.toLong())
        running = true
        lastError = null
        app.vpn = this
        app.startedWithoutNetwork = false
        app.readKillSwitch()
        watchUnderlay()
    }

    /** A new TUN after a change of the routes (Android can not change the routes of a running VPN). */
    @Synchronized
    fun rebuild() {
        if (!running) return
        try {
            app.core.restart(establish().toLong())
        } catch (e: Exception) {
            Log.e(KeystorePlatform.TAG, "the new TUN failed", e)
            lastError = e.message
        }
    }

    private fun establish(): Int {
        val cfg = JSONObject(app.core.vpnConfig())
        val b = Builder().setSession(getString(R.string.app_name)).setMtu(cfg.optInt("mtu", 1300))
        cfg.strings("addresses").forEach { val (a, n) = prefix(it); b.addAddress(a, n) }
        cfg.strings("routes").forEach { val (a, n) = prefix(it); b.addRoute(a, n) }
        cfg.strings("excluded").forEach { val (a, n) = prefix(it); b.excludeRoute(IpPrefix(a, n)) }
        cfg.strings("dns").forEach { b.addDnsServer(it) }
        cfg.strings("search").forEach { b.addSearchDomain(it) }
        b.addDisallowedApplication(packageName)
        val pfd = b.establish() ?: error("the VPN is not allowed: connect in the app once (VpnService.prepare)")
        return pfd.detachFd()
    }

    /** The DNS servers of the underlay network: the core forwards the names outside the zone to them. */
    private fun watchUnderlay() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                app.core.setUnderlayDNS(lp.dnsServers.joinToString(",") { it.hostAddress ?: "" })
            }
        }
        cm.registerDefaultNetworkCallback(cb) // the app is outside the VPN: its default network is the underlay
        callback = cb
    }

    @Synchronized
    private fun stopVpn() {
        if (!running) return
        callback?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        callback = null
        app.core.stop()
        running = false
        app.vpn = null
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "io.github.scm2342.magrathea.STOP"

        /** The error of the last start, for the UI. */
        @Volatile
        var lastError: String? = null

        private fun prefix(s: String): Pair<InetAddress, Int> {
            val (a, n) = s.split("/", limit = 2)
            return InetAddress.getByName(a) to n.toInt()
        }

        private fun JSONObject.strings(name: String): List<String> {
            val a = optJSONArray(name) ?: return emptyList()
            return List(a.length()) { a.getString(it) }
        }
    }
}
