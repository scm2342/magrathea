package io.github.scm2342.magrathea

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.scm2342.magrathea.mobile.Mobile
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

/**
 * The Network tab: the peers of this device and their paths (direct, or through a relay; plan 34), a path card for
 * the selected peer, the addresses, the DNS and the certificates.
 */
@Composable
fun NetworkTab(model: AppModel) {
    val s = model.status
    var filter by rememberSaveable { mutableStateOf("all") }
    var selected by rememberSaveable { mutableStateOf("") }
    val tunnels = s?.tunnels() ?: emptyList()
    val relays = tunnels.flatMap { it.list("relays") }.toSet()
    val exit = s?.optJSONObject("exit")?.optString("active") ?: ""
    fun note(t: JSONObject): String = listOfNotNull(
        if (t.optString("name") == exit) "exit node in use" else null,
        if (t.optString("name") in relays) "relay" else null,
    ).joinToString(", ")
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Network", style = MaterialTheme.typography.headlineSmall)
        val conn = connState(model.running, s)
        if (conn != Conn.CONNECTED) StatusLine(conn.icon(), conn.text)
        if (tunnels.isNotEmpty()) {
            val direct = tunnels.count { it.optString("path") == "direct" }
            val relayed = tunnels.count { it.optString("path") == "relay" }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("all" to "All ${tunnels.size}", "direct" to "Direct $direct", "relay" to "Relay $relayed").forEach { (k, label) ->
                    FilterChip(selected = filter == k, onClick = { filter = k }, label = { Text(label) })
                }
            }
        }
        SectionCard("Peers", Icons.Network) {
            val shown = tunnels.filter { filter == "all" || it.optString("path") == filter }
            when {
                tunnels.isEmpty() -> Text(if (model.running) "No tunnel yet" else "Not connected")
                shown.isEmpty() -> Text("No peer with this path.")
            }
            shown.forEachIndexed { i, t ->
                if (i > 0) HorizontalDivider()
                PeerRow(t, note(t)) {
                    selected = if (selected == t.optString("name")) "" else t.optString("name")
                    model.tunnelNotice = null
                }
                // The path of the selected peer, directly below it (in view after the tap).
                if (selected.isNotEmpty() && t.optString("name") == selected) {
                    PathCard(s?.optString("deviceName") ?: "this device", t)
                    // Release 0.28: close the tunnel, so that it is built again (for example to leave a relay).
                    OutlinedButton(onClick = { model.reconnect(t.list("overlayAddresses").firstOrNull() ?: t.optString("name")) }) {
                        Text("Reconnect")
                    }
                    model.tunnelNotice?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            }
            if (shown.isNotEmpty()) {
                Text("Tap a peer for its path.", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        // Plan 65 step a: the new tunnels of this device and the time until each one carried traffic. The core gives
        // the text; the app shows the time in the time zone of the phone (Go has no local time zone on Android).
        s?.let { st ->
            val lines = Mobile.connectLines(st.toString()).lines().filter { it.isNotEmpty() }
            val connects = st.optJSONArray("connects")
            if (lines.isNotEmpty() && connects != null) {
                SectionCard("New tunnels") {
                    val time = DateFormat.getTimeInstance(DateFormat.MEDIUM)
                    lines.forEachIndexed { i, line ->
                        val at = connects.optJSONObject(i)?.optString("timeMs")?.toLongOrNull()
                        Text(listOfNotNull(at?.let { time.format(Date(it)) }, line).joinToString("  "),
                            style = MaterialTheme.typography.bodySmall)
                    }
                    Text("The newest first; the time until the tunnel carried traffic. A restart of the VPN deletes them.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        model.vpn?.let { v ->
            SectionCard("Addresses of this device") {
                v.list("addresses").forEach { Text(it, fontFamily = FontFamily.Monospace) }
            }
        }
        s?.optJSONObject("dns")?.let { d ->
            SectionCard("DNS") {
                Text(if (d.optString("mode") == "off") "Off: ${d.optString("reason")}"
                else "Zone ${d.optString("zone")} (${d.optInt("names")} names), mode ${d.optString("mode")}")
            }
        }
        s?.let { st ->
            SectionCard("Certificates") {
                val c = st.optJSONArray("certificates")
                for (i in 0 until (c?.length() ?: 0)) {
                    val o = c!!.getJSONObject(i)
                    val notAfter = o.optString("notAfterMs").toLongOrNull() ?: 0
                    val until = DateFormat.getDateTimeInstance().format(Date(notAfter))
                    val name = "${Mobile.label("certificate", o.optString("kind")).replaceFirstChar { it.uppercase() }}${if (o.optBoolean("inUse")) " (in use)" else ""}"
                    // An expired certificate blocks the device: a warning with an icon and a text, not only a color.
                    if (notAfter < System.currentTimeMillis()) {
                        StatusLine(Icons.Warning, "$name: expired on $until", tint = MaterialTheme.colorScheme.error)
                    } else {
                        Text("$name: valid until $until")
                    }
                }
            }
        }
    }
}

/** The path from this device to a peer: "pixel → n1 → nas". TalkBack reads "pixel to n1, relay, to nas". */
@Composable
fun PathCard(device: String, t: JSONObject) {
    val peer = t.optString("name").ifEmpty { t.list("overlayAddresses").firstOrNull() ?: "?" }
    val relays = t.list("relays")
    val path = t.optString("path")
    val spoken = when (path) {
        "direct" -> "$device to $peer, direct"
        "relay" -> "$device to " + relays.joinToString(", ") { "$it, relay" } + ", to $peer"
        else -> "$device to $peer, no path yet"
    }
    SectionCard("Path to $peer", if (path == "relay") Icons.Relay else Icons.Direct) {
        Row(Modifier.clearAndSetSemantics { contentDescription = spoken }, verticalAlignment = Alignment.CenterVertically) {
            Hop(device)
            if (path == "relay") {
                relays.forEach { r -> Arrow(Icons.Relay); Hop(r) }
            }
            Arrow(if (path == "none") Icons.Warning else Icons.Direct)
            Hop(peer)
        }
        Text(
            when (path) {
                "direct" -> "A direct path: the packets go to $peer without a relay." +
                    t.optString("underlayAddress").let { if (it.isEmpty()) "" else " The address of $peer: $it." }
                "relay" -> "No direct path (for example NAT on both sides). The packets go through the relay. " +
                    "The relay can not read the traffic."
                else -> "No path yet: Nebula tries to reach $peer."
            },
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
private fun Hop(name: String) {
    Text(name, style = MaterialTheme.typography.titleSmall)
}

@Composable
private fun Arrow(icon: ImageVector) {
    Spacer(Modifier.width(6.dp))
    Icon(icon, contentDescription = null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
    Spacer(Modifier.width(6.dp))
}
