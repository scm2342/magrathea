package io.github.scm2342.magrathea

import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.github.scm2342.magrathea.mobile.Mobile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * The Home tab: the status hero (connected, the peers direct or through a relay, the exit node) with the connection
 * switch, the hints (update necessary, kill switch) and the selection of the exit node.
 */
@Composable
fun HomeTab(app: MagratheaApp, model: AppModel, open: (String) -> Unit) {
    val context = LocalContext.current
    fun start() {
        try {
            context.startService(Intent(context, MagratheaVpnService::class.java))
        } catch (e: Exception) {
            app.starting = false
            MagratheaVpnService.lastError = e.message
        }
    }
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) start() else app.starting = false
        model.refresh()
    }
    // Release 0.34: the question before "Disconnect" when "Block connections without VPN" is on, and plan 68 §4.6.
    var confirmOff by remember { mutableStateOf(false) }
    fun vpnSettings() = context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
    fun connect(on: Boolean, confirmed: Boolean = false) {
        // Plan 68 §4.6: also with connection.end_session and a short limit (the next connect needs a login).
        if (!on && !confirmed && model.running && (model.block || model.notices.disconnect.isNotEmpty())) {
            confirmOff = true
            return
        }
        // ANDROID-21: the error of an earlier start goes with a new action.
        MagratheaVpnService.lastError = null
        if (on) {
            model.switchError = null
            // ANDROID-03 (plan 67 R2): "Connecting" at once, also while Android asks for the VPN permission.
            app.starting = true
            val i = VpnService.prepare(context)
            if (i != null) consent.launch(i) else start()
        } else {
            // Release 0.33 (ADR-0066): the core keeps the state "disconnected by the user" and reports it first.
            model.disconnect {
                context.startService(Intent(context, MagratheaVpnService::class.java).setAction(MagratheaVpnService.ACTION_STOP))
            }
        }
        model.refresh()
    }
    if (confirmOff) {
        AlertDialog(
            onDismissRequest = { confirmOff = false },
            title = { Text("Disconnect?") },
            text = {
                ScrollText(listOf(Mobile.disconnectNotice(model.block), model.notices.disconnect)
                    .filter { it.isNotEmpty() }.joinToString("\n\n"))
            },
            confirmButton = { TextButton(onClick = { confirmOff = false; connect(false, confirmed = true) }) { Text("Disconnect") } },
            dismissButton = {
                WrapRow(spacing = 0.dp) {
                    if (model.block) TextButton(onClick = { confirmOff = false; vpnSettings() }) { Text("VPN settings") }
                    TextButton(onClick = { confirmOff = false }) { Text("Cancel") }
                }
            },
        )
    }
    val s = model.status
    val v = model.vpn
    val n = model.notices
    val running = model.running
    val conn = model.conn
    val busy = model.switching
    // The network does not permit a disconnect (protojson omits false: a missing field is false).
    val alwaysOn = running && s != null && !s.optBoolean("disconnectPermitted")
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(s?.optString("networkName")?.ifEmpty { null } ?: "Magrathea", style = MaterialTheme.typography.headlineSmall)
        StatusCard(
            conn,
            title = s?.optString("deviceName") ?: "",
            detail = (v?.list("addresses") ?: emptyList()).joinToString(" · "),
            onToggle = ::connect,
            enabled = !alwaysOn,
            busy = busy,
        ) {
            s?.let { TunnelSummary(it, conn) }
        }
        s?.optString("deviceState")?.takeIf { it.isNotEmpty() && it != "active" }?.let {
            // Plan 67 B11: the notice with the next step and, while the device waits, the verification code.
            StatusLine(Icons.Info, n.state.ifEmpty { "State of this device: ${Mobile.label("state", it)}" })
        }
        model.error?.let { ErrorText(it) }
        model.switchError?.let { ErrorText(it) }
        // Release 0.33 (ADR-0066): the switch of the user and the setting connection.user_disconnect.
        if (!running && (s?.optString("disconnectedMs") ?: "").isNotEmpty()) {
            StatusLine(Icons.Info, "Disconnected by you: the device does not contact the network until you connect.")
        }
        if (alwaysOn) {
            StatusLine(Icons.Info, "Always on: your network does not permit a disconnect.")
        }
        // The device features that this app lacks (question 174): the user must update the app.
        n.update.takeIf { it.isNotEmpty() }?.let { notices ->
            WarningCard("Update necessary") { notices.lines().forEach { Text(it) } }
        }
        // Questions 534 and 535: a route of the network that overlaps the local network of the phone.
        n.overlap.takeIf { it.isNotEmpty() }?.let { notices ->
            WarningCard("Routes and the local network") {
                notices.lines().forEach { Text(it) }
                Text("An address can not be on the local network and in the route at the same time. Tell your admin when a host is not reachable.")
            }
        }
        // Plan 79 section 4.10: the causes of a restriction by a gatekeeper and its notices. The text of a gatekeeper
        // has the label "not verified" (the core writes it); the app shows it as plain text and opens no address from it.
        n.restrictions.takeIf { it.isNotEmpty() }?.let { notices ->
            WarningCard("Restricted") { notices.lines().forEach { Text(it) } }
        }
        // Release 0.35 (plan 47): the documents that wait. ANDROID-17: each card has a button to the place it names.
        n.documents.takeIf { it.isNotEmpty() }?.let { notices ->
            WarningCard("Documents") {
                notices.lines().forEach { Text(it) }
                OutlinedButton(onClick = { open("documents") }) { Text("Open Documents") }
            }
        }
        // Release 0.40 (plan 47 §6.1): a session of an admin under the debug grant; the tab Settings, Debug mode ends it.
        n.debug.takeIf { it.isNotEmpty() }?.let { notices ->
            WarningCard("Debug session") {
                notices.lines().forEach { Text(it) }
                OutlinedButton(onClick = { open("debug") }) { Text("Open Debug mode") }
            }
        }
        // Plan 68 §4.5: the network access (a confirmation limit of 24 hours or shorter: also its end before the
        // warning) and the confirmation limit. "Log in" opens Account, also while the login session is valid (§4.8).
        val a = n.access
        // The notifications of the network access need the permission of Android: ask for it with a short limit.
        LaunchedEffect(a.short) {
            if (a.short && context.checkSelfPermission(
                    android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                (context as? android.app.Activity)?.requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 41)
            }
        }
        if (a.urgent) {
            WarningCard(if (a.short || a.state == NetworkAccess.ENDED) "Network access" else "Confirm this device") {
                Text(a.text)
                if (model.renewing) {
                    Busy("Renewing the network access …")
                } else if (a.login) {
                    OutlinedButton(onClick = { open("account") }) { Text("Log in") }
                }
            }
        } else if (a.state == NetworkAccess.INFORMATION && a.text.isNotEmpty()) {
            StatusLine(Icons.Info, a.text)
        }
        // Release 0.34: the switches of Android, read from the running VPN (the app can not set them).
        if (running && model.switchesKnown) {
            StatusLine(Icons.Info, "Android: Always-on VPN ${onOff(model.alwaysOn)}, " +
                "block connections without VPN ${onOff(model.block)}")
        }
        Mobile.killSwitchNotice(v?.optBoolean("kill_switch") == true, running, model.switchesKnown, model.alwaysOn,
            model.block).takeIf { it.isNotEmpty() }?.let { text ->
            WarningCard(if (running) "Turn on the kill switch" else "Other apps have no internet") {
                Text(text)
                OutlinedButton(onClick = ::vpnSettings) { Text("VPN settings") }
            }
        }
        s?.optJSONObject("exit")?.let { e -> ExitSection(app, e, running) { model.refresh() } }
        // A second, clear text target next to the switch of the card. ANDROID-03: while a start or a stop runs, it is
        // disabled and says what runs.
        if (busy) {
            Button(onClick = {}, Modifier.fillMaxWidth(), enabled = false) {
                CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                Spacer(Modifier.width(8.dp))
                Text(if (app.stopping) "Disconnecting …" else "Connecting …")
            }
        } else if (running) {
            if (!alwaysOn) {
                OutlinedButton(onClick = { connect(false) }, Modifier.fillMaxWidth()) { Text("Disconnect") }
            }
        } else {
            Button(onClick = { connect(true) }, Modifier.fillMaxWidth()) { Text("Connect") }
        }
    }
}

private fun onOff(b: Boolean) = if (b) "on" else "off"

/** The summary of the tunnels in the status card: the peers direct and through a relay, and the exit node. */
@Composable
fun TunnelSummary(st: JSONObject, conn: Conn) {
    if (conn != Conn.CONNECTED) return
    val tunnels = st.tunnels()
    val direct = tunnels.count { it.optString("path") == "direct" }
    val relayed = tunnels.filter { it.optString("path") == "relay" }
    WrapRow(spacing = 16.dp) {
        StatusLine(Icons.Direct, "$direct direct")
        if (relayed.isNotEmpty()) {
            val via = relayed.flatMap { it.list("relays") }.distinct().joinToString(", ").ifEmpty { "a relay" }
            StatusLine(Icons.Relay, "via $via: ${relayed.size}")
        }
    }
    st.optJSONObject("exit")?.let { e ->
        val active = e.optString("active")
        when {
            // Plan 72: the exit node has no tunnel, and there is no kill switch.
            e.optBoolean("fallBack") -> StatusLine(Icons.Exit, "Exit node $active is not reachable: direct traffic")
            active.isNotEmpty() -> StatusLine(Icons.Exit, "Exit node: $active")
            e.list("exitNodes").isNotEmpty() -> StatusLine(Icons.Exit, "No exit node (only the overlay)")
        }
    }
}

/** The tunnels of a status. */
fun JSONObject.tunnels(): List<JSONObject> {
    val t = optJSONArray("tunnels") ?: return emptyList()
    return List(t.length()) { t.getJSONObject(it) }
}

@Composable
fun ExitSection(app: MagratheaApp, e: JSONObject, running: Boolean, onChange: () -> Unit) {
    val nodes = e.list("exitNodes")
    if (nodes.isEmpty() || e.optString("mode") == "off") return
    val scope = rememberCoroutineScope()
    var error by remember { mutableStateOf<String?>(null) }
    SectionCard("Exit node", Icons.Exit) {
        Text("Mode: ${Mobile.label("exit-mode", e.optString("mode"))}. In use: ${e.optString("active").ifEmpty { "none" }}")
        if (e.optBoolean("fallBack")) {
            Text("${e.optString("active")} is not reachable. Your internet traffic and names go directly, not through the " +
                "exit node, until it is reachable again.")
        }
        e.optString("reason").takeIf { it.isNotEmpty() && e.optString("active").isEmpty() }?.let {
            Text(it, style = MaterialTheme.typography.bodySmall)
        }
        val options = listOf("" to "The default of the network") + nodes.map { it to it } +
            (if (e.optString("mode") != "required") listOf("off" to "No exit node (only the overlay)") else emptyList())
        Column(Modifier.selectableGroup()) {
            options.forEach { (value, label) ->
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        .selectable(selected = e.optString("selection") == value, enabled = running, role = Role.RadioButton, onClick = {
                            scope.launch {
                                try {
                                    withContext(Dispatchers.IO) { app.core.setExit(value) }
                                    error = null
                                } catch (x: Exception) {
                                    error = x.message
                                }
                                onChange()
                            }
                        }),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = e.optString("selection") == value, onClick = null, enabled = running)
                    Text(label, Modifier.padding(start = 8.dp))
                }
            }
        }
        if (e.optBoolean("blockLocalNetwork")) {
            Text("The local network is blocked.", style = MaterialTheme.typography.bodySmall)
        }
        if (!running) Text("Connect to change the exit node.", style = MaterialTheme.typography.bodySmall)
        error?.let { ErrorText(it) }
    }
}
