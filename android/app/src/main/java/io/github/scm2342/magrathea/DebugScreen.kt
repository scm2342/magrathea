package io.github.scm2342.magrathea

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.scm2342.magrathea.mobile.Mobile
import java.text.DateFormat
import java.util.Date
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

// The debug mode (release 0.17, plan 29): a user with the role debugger reads the state, the network, the logs and
// the metrics of this device until the end; never keys or traffic. The user turns it on here.
@Composable
fun DebugSection(app: MagratheaApp, running: Boolean, tick: Int, onChange: () -> Unit) {
    val scope = rememberCoroutineScope()
    var debug by remember { mutableStateOf<JSONObject?>(null) }
    var readError by remember { mutableStateOf<String?>(null) } // ANDROID-18: the read failed
    var error by remember { mutableStateOf<String?>(null) }
    var hours by remember { mutableStateOf(4) }
    var mcp by remember { mutableStateOf(false) }
    val scopes = listOf("state", "network", "logs", "metrics")
    // The labels of the scopes (the key stays the value). S-467: they name the data of each scope, as the text of
    // the debug grant (the local networks and the DNS servers of the place, the lines of Nebula).
    val scopeLabels = mapOf(
        "state" to "State of the device (versions, settings, certificates, the local networks that overlap a route)",
        "network" to "Network and tunnels, with the addresses of the peers, the local networks and the DNS servers " +
            "of the Wi-Fi or mobile network (they tell where the phone is)",
        "logs" to "Logs of the app, the agent and Nebula, with the names and the addresses of the peers",
        "metrics" to "Metrics of the agent",
    )
    val chosen = remember { mutableStateMapOf<String, Boolean>().apply { scopes.forEach { put(it, true) } } }
    // ANDROID-02: the poll runs only while the app is on the screen; after an error the interval doubles, up to 1
    // minute.
    val lifecycle = (LocalContext.current as LifecycleOwner).lifecycle
    LaunchedEffect(tick) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            var wait = 5_000L
            while (true) {
                try {
                    debug = JSONObject(withContext(Dispatchers.IO) { app.core.debug() })
                    readError = null
                    wait = 5_000L
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    readError = e.message
                    wait = minOf(wait * 2, 60_000L)
                }
                delay(wait)
            }
        }
    }
    fun run(f: () -> Unit) = scope.launch {
        try {
            withContext(Dispatchers.IO) { f() }
            error = null
        } catch (x: Exception) {
            error = x.message
        }
        onChange()
    }
    val d = debug
    if (d == null) {
        // ANDROID-18: the section says why it has no content.
        val e = readError
        // ANDROID-06: the first read runs.
        Section("Debug mode") {
            if (e != null) ErrorText("The app can not read the debug mode: $e") else Busy("Reading the debug mode …")
        }
        GrantSection(app, running, onChange)
        return
    }
    Section("Debug mode") {
        val until = d.optString("untilMs").toLongOrNull() ?: 0L
        val server = d.optString("serverUntilMs").toLongOrNull() ?: 0L
        val adminUntil = d.optString("adminUntilMs").toLongOrNull() ?: 0L
        val pause = d.optString("pauseUntilMs").toLongOrNull() ?: 0L
        val grant = d.optJSONObject("grant")
        val fmt = DateFormat.getDateTimeInstance()
        // Release 0.40 (plan 47 §6.1): the session of an admin under the debug grant, the grant, and the pause.
        // Plan 65 §5: a session without an end (the largest Long), and a grant without the end by the user.
        val noUserEnd = grant?.optJSONObject("limits")?.optBoolean("noUserEnd") ?: false
        if (adminUntil > System.currentTimeMillis()) {
            WarningCard("Debug session of an admin") {
                val end = if (adminUntil == Long.MAX_VALUE) "without an end" else "until ${fmt.format(Date(adminUntil))}"
                Text("${d.optString("admin")} started a debug session on this phone $end.")
                if (noUserEnd) {
                    Text("The debug grant does not permit you to end it: only the withdrawal of the grant ends it.")
                } else {
                    Button(enabled = running, onClick = { run { app.core.setDebug(false, 0, "", false) } }) { Text("End now") }
                }
            }
        }
        grant?.let {
            Text("Debug grant: \"${it.optString("title")}\" version ${it.optInt("version")} accepted.",
                style = MaterialTheme.typography.bodySmall)
            // S-190: the withdrawal of the grant of this phone, without the list of a node.
            val context = LocalContext.current
            // ANDROID-18: as the other controls, only with the connection (the server nodes record the withdrawal).
            OutlinedButton(enabled = running, onClick = {
                unlock(context, "Debug grant", "Unlock to withdraw the debug grant",
                    { run { app.core.setGrant(it.optString("documentId"), "", false) } }, { error = it })
            }) { Text("Withdraw the grant") }
        }
        if (pause > System.currentTimeMillis()) {
            Text("No session of an admin until ${fmt.format(Date(pause))} (you ended a session).",
                style = MaterialTheme.typography.bodySmall)
        }
        when {
            adminUntil > System.currentTimeMillis() -> {}
            until > 0 -> {
                Text("On until ${fmt.format(Date(until))}, scopes ${d.list("scopes").joinToString(", ")}" +
                    if (d.optBoolean("mcp")) ", also MCP sessions" else "")
                OutlinedButton(enabled = running, onClick = { run { app.core.setDebug(false, 0, "", false) } }) { Text("Turn off") }
            }
            server > System.currentTimeMillis() && grant == null ->
                Text("On until ${fmt.format(Date(server))}: an admin turned it on (a service device).")
            else -> {
                Text("Off. A debugger reads only the data of the scopes, until the end; never keys or traffic.",
                    style = MaterialTheme.typography.bodySmall)
                listOf(1, 4, 24).forEach { h ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(selected = hours == h, role = Role.RadioButton,
                        onClick = { hours = h }), verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = hours == h, onClick = null)
                        Text(if (h == 1) "For 1 hour" else "For $h hours", Modifier.padding(start = 8.dp))
                    }
                }
                scopes.forEach { sc ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(selected = chosen[sc] == true, role = Role.Checkbox,
                        onClick = { chosen[sc] = chosen[sc] != true }), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = chosen[sc] == true, onCheckedChange = null)
                        Text(scopeLabels[sc] ?: sc, Modifier.padding(start = 8.dp))
                    }
                }
                // ANDROID-18: with the setting of MCP sessions always on, the box is checked and fixed, with the reason.
                val mcpAlways = d.optBoolean("mcpAlways")
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(selected = mcp || mcpAlways, enabled = !mcpAlways,
                    role = Role.Checkbox, onClick = { mcp = !mcp }), verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = mcp || mcpAlways, onCheckedChange = null, enabled = !mcpAlways)
                    Text("Also the queries of MCP sessions (an AI tool)", Modifier.padding(start = 8.dp))
                }
                if (mcpAlways) {
                    Text("Your settings always permit MCP sessions.", style = MaterialTheme.typography.bodySmall)
                }
                Button(enabled = running && chosen.values.any { it }, onClick = {
                    val list = scopes.filter { chosen[it] == true }.joinToString(",")
                    run { app.core.setDebug(true, hours * 3_600_000L, list, mcp) }
                }) { Text("Turn on") }
            }
        }
        val queries = d.optJSONArray("queries")
        for (i in 0 until minOf(queries?.length() ?: 0, 5)) {
            val q = queries!!.getJSONObject(i)
            val who = q.optString("debugger") + q.optString("origin").let { if (it.isEmpty()) "" else " through $it" }
            Text("${fmt.format(Date(q.optString("timeMs").toLongOrNull() ?: 0))}  ${q.optString("scope")}  $who",
                style = MaterialTheme.typography.bodySmall)
        }
        if (!running) Text("Connect to change the debug mode or the grant.", style = MaterialTheme.typography.bodySmall)
        error?.let { ErrorText(it) }
    }
    GrantSection(app, running, onChange)
}

// The debug grant (release 0.40, plan 47 §6.1): with it, an owner or an admin can start a debug session on this phone
// without the user, in its limits. The text is plain text; accept and withdraw need the lock of the phone.
@Composable
fun GrantSection(app: MagratheaApp, running: Boolean, onChange: () -> Unit) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var grants by remember { mutableStateOf<org.json.JSONArray?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(false) }
    fun load() = scope.launch {
        loading = true
        try {
            grants = withContext(Dispatchers.IO) { JSONObject(app.core.grants()).optJSONArray("grants") ?: org.json.JSONArray() }
            error = null
        } catch (x: Exception) {
            error = x.message
        }
        loading = false
    }
    fun set(id: String, hash: String, accept: Boolean) = unlock(context, "Grant",
        if (accept) "Unlock to accept the grant" else "Unlock to withdraw the grant", {
            scope.launch {
                try {
                    withContext(Dispatchers.IO) { app.core.setGrant(id, hash, accept) }
                    error = null
                    // S-199: the notification of a session of an admin needs the permission of Android 13 and later.
                    if (accept) (context as? android.app.Activity)?.requestPermissions(
                        arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 40)
                } catch (x: Exception) {
                    error = x.message
                }
                onChange()
                load()
            }
        }, { error = it })
    Section("Grants of this phone") {
        val list = grants
        if (list == null) {
            Text("The grants of your network: the debug grant (an admin can start a debug session on this phone " +
                "without you, in its limits; this phone shows each session, and you can end it), the reporting " +
                "grant, the carrier grant and the locked settings.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(enabled = running && !loading, onClick = { load() }) { Text("Show the grants of this phone") }
            if (loading) Busy(ASKING)
        } else if (list.length() == 0) {
            Text("The network has no grant for this phone: only you turn on a debug session.")
        } else {
            for (i in 0 until list.length()) {
                val g = list.getJSONObject(i)
                val accepted = (g.optString("acceptedMs").toLongOrNull() ?: 0L) > 0
                val type = g.optString("type").ifEmpty { "debug-grant" }
                Text(g.optString("title"), style = MaterialTheme.typography.titleSmall)
                // Release 0.40 (plan 47 §6.2, §6.3): the carrier grant and the locked settings have a version for this
                // phone (its roles or its locks); the debug grant has the version of the network.
                Text(when (type) {
                    "carrier" -> "Carrier grant: this phone carries the traffic of others (a gateway or an exit node)."
                    "locked-settings" -> "Locked settings: the admin fixes some settings of this phone."
                    "reporting" -> "Reporting grant: this phone sends reports (health, services, peers) in its limits."
                    else -> "Debug grant: an admin can start a debug session on this phone in its limits."
                }, style = MaterialTheme.typography.bodySmall)
                Text((if (type == "debug-grant" || type == "reporting") "Version ${g.optInt("version")}: " else "") +
                    if (accepted) "accepted on this phone" else "not accepted",
                    style = MaterialTheme.typography.bodySmall)
                Text(g.optString("text"))
                val hash = android.util.Base64.decode(g.optString("hash"), android.util.Base64.DEFAULT)
                    .joinToString("") { "%02x".format(it) }
                if (accepted) {
                    OutlinedButton(enabled = running, onClick = { set(g.optString("documentId"), hash, false) }) { Text("Withdraw") }
                } else if (hash.isNotEmpty()) {
                    Button(enabled = running, onClick = { set(g.optString("documentId"), hash, true) }) {
                        Text(if (type == "debug-grant") "Accept version ${g.optInt("version")}" else "Accept")
                    }
                }
            }
        }
        error?.let { ErrorText(it) }
    }
}


/** The debug mode as a screen of the Settings tab. */
@Composable
fun DebugScreen(app: MagratheaApp, model: AppModel, onBack: () -> Unit) {
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenHeader("Debug mode", onBack)
        DebugSection(app, model.running, 0) { model.refresh() }
        CaptureSection(app)
        ShareLogsSection(app)
    }
}
