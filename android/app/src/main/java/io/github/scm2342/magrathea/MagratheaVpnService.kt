package io.github.scm2342.magrathea

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import io.github.scm2342.magrathea.mobile.Mobile
import org.json.JSONObject
import java.net.InetAddress

/**
 * The VPN (plan 28): the TUN from VPNConfig of the core; Nebula and the agent loop run in the core. The app is
 * outside its own VPN (spike exit-node): the Nebula UDP socket and the API calls use the underlay.
 */
class MagratheaVpnService : VpnService() {
    private val app get() = application as MagratheaApp
    @Volatile
    private var running = false
    // The start of the VPN that the watcher thread of the debug sessions belongs to (ANDROID-02): a Disconnect and a
    // Connect in less than 15 seconds do not leave two threads.
    @Volatile
    private var generation = 0
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var underlayThread: HandlerThread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_END_DEBUG) { // S-199: "End now" of the notification of a debug session
            Thread {
                try {
                    app.core.setDebug(false, 0, "", false)
                } catch (e: Exception) {
                    Log.w(KeystorePlatform.TAG, "the end of the debug session", e)
                }
                getSystemService(NotificationManager::class.java)?.cancel(DEBUG_NOTIFICATION)
            }.start()
            return START_STICKY
        }
        if (intent?.action == ACTION_STOP_CAPTURE) { // plan 75: "Stop" of the notification of a capture
            Thread {
                try {
                    app.core.stopCapture()
                } catch (e: Exception) {
                    Log.w(KeystorePlatform.TAG, "the stop of the capture", e)
                }
                getSystemService(NotificationManager::class.java)?.cancel(CAPTURE_NOTIFICATION)
            }.start()
            return START_STICKY
        }
        if (intent?.action == ACTION_STOP) {
            // ANDROID-04: not on the main thread: the stop waits for a start that runs (up to 15 s) and for the agent
            // loop (up to 10 s).
            stopAsync { stopSelf() }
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
        app.starting = true
        Thread {
            try {
                startVpn()
            } catch (e: Exception) {
                Log.e(KeystorePlatform.TAG, "the VPN did not start", e)
                lastError = e.message
                stopSelf()
            } finally {
                app.starting = false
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
        app.core.networkEvent("vpn start", "")
        running = true
        generation++
        lastError = null
        app.vpn = this
        app.startedWithoutNetwork = false
        app.readKillSwitch()
        watchUnderlay()
        watchDebug()
    }

    /**
     * S-199 (plan 47 §6.1): a notification when an admin starts a debug session under the debug grant, with "End
     * now". No name of the admin (the lock screen can show it); the tab Settings, "Debug mode" has it. Also the
     * notifications of the reads of the identified values (plan 65) and of the network access (plan 68).
     */
    private fun watchDebug() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(NotificationChannel(DEBUG_CHANNEL, "Debug sessions of an admin",
            NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(REPORTS_CHANNEL, "Reads of the identified values of this phone",
            NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(ACCESS_CHANNEL, "The network access of this phone",
            NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CAPTURE_CHANNEL, "The local diagnostic capture",
            NotificationManager.IMPORTANCE_LOW))
        val accessPrefs = getSharedPreferences("access", MODE_PRIVATE)
        val gen = generation
        Thread {
            var shown = ""
            var shownReads = ""
            var shownCapture = 0L
            while (running && gen == generation) {
                val raw = try {
                    app.core.status()
                } catch (e: Exception) {
                    "{}"
                }
                val st = try {
                    JSONObject(raw)
                } catch (e: Exception) {
                    JSONObject()
                }
                // Plan 65 §4: a person read the identified values of this phone (no names; the page Reports of the
                // web GUI has them).
                // A new reader changes the line: a new notification.
                val reads = Mobile.reportReadNotices(raw)
                if (reads.isNotEmpty() && reads != shownReads) {
                    val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                        PendingIntent.FLAG_IMMUTABLE)
                    nm.notify(REPORTS_NOTIFICATION, Notification.Builder(this, REPORTS_CHANNEL)
                        .setSmallIcon(R.drawable.ic_launcher_monochrome)
                        .setContentTitle("Magrathea: a person read the identified values")
                        .setContentText(reads)
                        .setStyle(Notification.BigTextStyle().bigText(reads))
                        .setContentIntent(open)
                        .setAutoCancel(true)
                        .build())
                    shownReads = reads
                } else if (reads.isEmpty() && shownReads != "") {
                    nm.cancel(REPORTS_NOTIFICATION)
                    shownReads = ""
                }
                notifyAccess(nm, NetworkAccess.of(raw), accessPrefs)
                shownCapture = notifyCapture(nm, st.optString("captureUntilMs").toLongOrNull() ?: 0L, shownCapture)
                val until = st.optString("debugAdminUntilMs").toLongOrNull() ?: 0L
                val now = System.currentTimeMillis()
                // Plan 65 §5 (question 562): a new notification each day of a long session.
                val start = st.optString("debugAdminStartMs").toLongOrNull() ?: 0L
                val day = if (start in 1..now) (now - start) / 86_400_000L else 0L
                val noUserEnd = st.optBoolean("debugAdminNoUserEnd")
                val key = "$until/$day/$noUserEnd"
                if (until > now && key != shown) {
                    val end = PendingIntent.getService(this, 0,
                        Intent(this, MagratheaVpnService::class.java).setAction(ACTION_END_DEBUG),
                        PendingIntent.FLAG_IMMUTABLE)
                    val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                        PendingIntent.FLAG_IMMUTABLE)
                    val time = if (until == Long.MAX_VALUE) "without an end" else "until " +
                        java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT)
                            .format(java.util.Date(until))
                    val text = "An admin started a debug session on this phone $time" +
                        if (noUserEnd) ". Only the withdrawal of the debug grant ends it." else ""
                    val b = Notification.Builder(this, DEBUG_CHANNEL)
                        .setSmallIcon(R.drawable.ic_launcher_monochrome) // one color: the status bar uses only the alpha
                        .setContentTitle("Magrathea: debug session of an admin")
                        .setContentText(text)
                        .setStyle(Notification.BigTextStyle().bigText(text))
                        .setContentIntent(open)
                        .setOngoing(true)
                    if (!noUserEnd) b.addAction(Notification.Action.Builder(null, "End now", end).build())
                    nm.notify(DEBUG_NOTIFICATION, b.build())
                    shown = key
                } else if (until <= now && shown != "") {
                    nm.cancel(DEBUG_NOTIFICATION)
                    shown = ""
                }
                Thread.sleep(15_000)
            }
            if (gen == generation) {
                nm.cancel(DEBUG_NOTIFICATION)
                nm.cancel(CAPTURE_NOTIFICATION)
            }
        }.start()
    }

    /**
     * Plan 75: a notification while a local diagnostic capture runs, with "Stop". It returns the end that it shows
     * (0: none).
     */
    private fun notifyCapture(nm: NotificationManager, until: Long, shown: Long): Long {
        if (until <= System.currentTimeMillis()) {
            if (shown != 0L) nm.cancel(CAPTURE_NOTIFICATION)
            return 0L
        }
        if (until == shown) return shown
        val stop = PendingIntent.getService(this, 1,
            Intent(this, MagratheaVpnService::class.java).setAction(ACTION_STOP_CAPTURE), PendingIntent.FLAG_IMMUTABLE)
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val time = java.text.DateFormat.getTimeInstance(java.text.DateFormat.SHORT).format(java.util.Date(until))
        val text = "A local diagnostic capture runs on this phone until $time. The file stays on this phone."
        nm.notify(CAPTURE_NOTIFICATION, Notification.Builder(this, CAPTURE_CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle("Magrathea: diagnostic capture")
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Stop", stop).build())
            .build())
        return until
    }

    /**
     * Plan 68 §5 (USE-07): one notification at the start of the warning of the network access, and one at its end;
     * as the event network-access of the tray. The last state and due time are in the preferences: a new start of the
     * VPN does not notify again. "Log in" opens Account.
     */
    private fun notifyAccess(nm: NotificationManager, a: NetworkAccess, prefs: android.content.SharedPreferences) {
        val last = prefs.getString("notified", "") ?: ""
        if (!a.urgent) {
            if (last.isNotEmpty()) {
                nm.cancel(ACCESS_NOTIFICATION)
                prefs.edit().remove("notified").apply()
            }
            return
        }
        val key = "${a.state}/${a.dueMs}"
        if (key == last) return
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (a.login) i.putExtra(MainActivity.EXTRA_OPEN, "account")
        val open = PendingIntent.getActivity(this, ACCESS_NOTIFICATION, i,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val b = Notification.Builder(this, ACCESS_CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle("Magrathea: network access")
            .setContentText(a.text)
            .setStyle(Notification.BigTextStyle().bigText(a.text))
            .setContentIntent(open)
            .setAutoCancel(true)
        if (a.login) b.addAction(Notification.Action.Builder(null, "Log in", open).build())
        nm.notify(ACCESS_NOTIFICATION, b.build())
        prefs.edit().putString("notified", key).apply()
    }

    /** A new TUN after a change of the routes (Android can not change the routes of a running VPN). */
    @Synchronized
    fun rebuild() {
        if (!running) return
        val fd = try {
            establish()
        } catch (e: Exception) {
            // Nebula continues with the old TUN.
            Log.e(KeystorePlatform.TAG, "the new TUN failed", e)
            lastError = "The VPN runs with its old settings: ${e.message}"
            return
        }
        try {
            app.core.restart(fd.toLong())
            app.core.networkEvent("vpn new tun", "the routes changed")
            lastError = null
        } catch (e: Exception) {
            // S-620: the core stopped the old Nebula, and the new one does not run. Without this stop, the app shows
            // "connected" and no traffic passes. On an own thread: the caller can be the agent loop, which the stop
            // waits for.
            Log.e(KeystorePlatform.TAG, "Nebula did not start with the new TUN: the VPN stops", e)
            lastError = "The VPN stopped: ${e.message}. Connect again."
            stopAsync { stopSelf() }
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

    /**
     * The DNS servers of the underlay network: the core forwards the names outside the zone to them. The connected
     * networks of the underlay: a network that is more specific than an unsafe route stays outside the VPN (question
     * 534); when the VPN configuration changes, the core calls changed() and the app makes a new TUN.
     *
     * The underlay is the best network with internet that is not a VPN. The default network callback gave the own
     * VPN (the field finding of 2026-12-23): addDisallowedApplication does not hide a VPN from the app that owns it.
     * A NetworkRequest has NOT_VPN by default. The callbacks run on an own thread: setUnderlayNetworks can make a new
     * TUN, and the main thread must stay free (bug report of 2026-12-01).
     */
    private fun watchUnderlay() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val thread = HandlerThread("magrathea-underlay").apply { start() }
        val cb = object : ConnectivityManager.NetworkCallback() {
            // The events of a local diagnostic capture (plan 75): the core records them only while a capture runs,
            // in the capture file on this phone (not in logcat).
            override fun onAvailable(network: Network) = app.core.networkEvent("available", "network $network")

            override fun onLost(network: Network) = app.core.networkEvent("lost", "network $network")

            override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) =
                app.core.networkEvent("capabilities", "network $network: $nc")

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                app.core.networkEvent("link", "network $network: $lp")
                // The name of the interface and the transport only: no addresses and no DNS servers in the log.
                val vpn = cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                Log.i(KeystorePlatform.TAG, "the underlay: ${lp.interfaceName} (vpn: $vpn)")
                if (vpn) return
                app.core.setUnderlayDNS(lp.dnsServers.joinToString(",") { it.hostAddress ?: "" })
                val connected = lp.linkAddresses.map { "${it.address.hostAddress}/${it.prefixLength}" } +
                    lp.routes.filter { !it.hasGateway() && !it.isDefaultRoute }.map { it.destination.toString() }
                app.core.setUnderlayNetworks(connected.joinToString(","))
            }
        }
        val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
        cm.registerBestMatchingNetworkCallback(request, cb, Handler(thread.looper))
        callback = cb
        underlayThread = thread
    }

    @Synchronized
    private fun stopVpn() {
        if (!running) return
        callback?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        callback = null
        underlayThread?.quitSafely()
        underlayThread = null
        app.core.networkEvent("vpn stop", "")
        app.core.stop()
        running = false
        app.vpn = null
    }

    /** Stops the VPN on a worker thread (ANDROID-04: Android calls onRevoke and onDestroy on the main thread). */
    private fun stopAsync(then: () -> Unit = {}) = Thread {
        try {
            stopVpn()
        } catch (e: Exception) {
            Log.e(KeystorePlatform.TAG, "the stop of the VPN", e)
        }
        app.stopping = false
        then()
    }.start()

    override fun onRevoke() {
        stopAsync()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopAsync()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "io.github.scm2342.magrathea.STOP"
        const val ACTION_END_DEBUG = "io.github.scm2342.magrathea.END_DEBUG"
        const val ACTION_STOP_CAPTURE = "io.github.scm2342.magrathea.STOP_CAPTURE"
        private const val DEBUG_CHANNEL = "debug"
        private const val DEBUG_NOTIFICATION = 40
        private const val REPORTS_CHANNEL = "reports"
        private const val REPORTS_NOTIFICATION = 41
        private const val ACCESS_CHANNEL = "access"
        private const val ACCESS_NOTIFICATION = 42
        private const val CAPTURE_CHANNEL = "capture"
        private const val CAPTURE_NOTIFICATION = 43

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
