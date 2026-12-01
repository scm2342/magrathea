package io.github.scm2342.magrathea

import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.scm2342.magrathea.mobile.Mobile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    private var shared by mutableStateOf("")
    private var sharedUri by mutableStateOf<Uri?>(null) // a join file from "open with": read off the UI thread (S-12)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        shared = sharedText(intent)
        val app = application as MagratheaApp
        setContent {
            LaunchedEffect(sharedUri) {
                sharedUri?.let { u ->
                    readJoinFile(contentResolver, u)
                        .onSuccess { shared = it }
                        .onFailure { Toast.makeText(this@MainActivity, it.message, Toast.LENGTH_LONG).show() }
                    sharedUri = null
                }
            }
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) {
                    var enrolled by remember { mutableStateOf(app.core.enrolled()) }
                    var screen by remember { mutableStateOf("device") }
                    when {
                        !enrolled -> JoinScreen(app, shared) { enrolled = true }
                        screen == "settings" -> SettingsScreen(app) { screen = "device" }
                        screen == "account" -> AccountScreen(app) { screen = "device" }
                        screen == "admin" -> AdminScreen(app) { screen = "device" }
                        else -> DeviceScreen(app) { screen = it }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        sharedText(intent).takeIf { it.isNotEmpty() }?.let { shared = it }
    }

    /** A join text from "share" (an MGJ1: text) or from "open with" (a join file). */
    private fun sharedText(i: Intent?): String = when (i?.action) {
        Intent.ACTION_SEND -> i.getStringExtra(Intent.EXTRA_TEXT) ?: ""
        Intent.ACTION_VIEW -> {
            sharedUri = i.data
            ""
        }
        else -> ""
    }
}

/** The fingerprint in groups of 4 hex digits: the user compares it with the administrator. */
fun groups(hex: String) = hex.chunked(4).joinToString(" ")

@Composable
fun JoinScreen(app: MagratheaApp, shared: String, onJoined: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var text by remember(shared) { mutableStateOf(shared) }
    var name by remember { mutableStateOf(Build.MODEL.lowercase().replace(Regex("[^a-z0-9-]+"), "-").trim('-').take(63)) }
    var peek by remember { mutableStateOf<JSONObject?>(null) }
    var result by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { u ->
            scope.launch {
                readJoinFile(context.contentResolver, u).onSuccess { text = it }.onFailure { error = it.message }
            }
        }
    }
    LaunchedEffect(text) {
        peek = null
        error = null
        if (text.isNotBlank()) {
            try {
                peek = JSONObject(app.core.peek(text))
            } catch (e: Exception) {
                error = e.message
            }
        }
    }
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Join a network", style = MaterialTheme.typography.headlineSmall)
        result?.let { r ->
            Text("Joined. State: ${r.optString("state")}.")
            Text("Verification code:")
            Text(r.optString("verification_code"), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleLarge)
            Text("Compare the code with the administrator if they ask for it.")
            Button(onClick = onJoined) { Text("Continue") }
            return@Column
        }
        Text("Scan the QR code of your administrator, open the join file, or paste the MGJ1: text.")
        if (scanning) {
            QrScanner(onResult = { text = it; scanning = false }, onCancel = { scanning = false })
            return@Column
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { scanning = true }) { Text("Scan QR code") }
            OutlinedButton(onClick = { open.launch(arrayOf("*/*")) }) { Text("Open join file") }
        }
        OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Join text") }, minLines = 3)
        peek?.let { p ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text("Network: ${p.optString("network")}", style = MaterialTheme.typography.titleMedium)
                    Text("Fingerprint:")
                    Text(groups(p.optString("fingerprint")), fontFamily = FontFamily.Monospace)
                    Text("Compare the fingerprint with your administrator before you join.")
                }
            }
            OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), label = { Text("Name of this device") })
            Button(enabled = !busy && name.isNotBlank(), onClick = {
                busy = true
                error = null
                scope.launch {
                    try {
                        val r = withContext(Dispatchers.IO) { app.core.join(text, name, p.optString("fingerprint")) }
                        result = JSONObject(r)
                    } catch (e: Exception) {
                        error = e.message
                    }
                    busy = false
                }
            }) { Text(if (busy) "Joining…" else "Join ${p.optString("network")}") }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}

@Composable
fun DeviceScreen(app: MagratheaApp, open: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf<JSONObject?>(null) }
    var vpn by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var tick by remember { mutableStateOf(0) }
    fun start() = context.startService(Intent(context, MagratheaVpnService::class.java))
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) start()
    }
    LaunchedEffect(tick) {
        while (true) {
            withContext(Dispatchers.IO) {
                try {
                    status = JSONObject(app.core.status())
                    vpn = JSONObject(app.core.vpnConfig())
                    error = MagratheaVpnService.lastError
                } catch (e: Exception) {
                    error = e.message
                }
            }
            delay(2000)
        }
    }
    val running = app.vpn != null
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("This device", style = MaterialTheme.typography.headlineSmall)
        val s = status
        if (s != null) {
            Text("${s.optString("deviceName")} in ${s.optString("networkName")} (${s.optString("deviceState")})")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { open("settings") }) { Text("Settings") }
            OutlinedButton(onClick = { open("account") }) { Text("Account") }
            OutlinedButton(onClick = { open("admin") }) { Text("Admin") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (!running) {
                Button(onClick = {
                    val i = VpnService.prepare(context)
                    if (i != null) consent.launch(i) else start()
                    tick++
                }) { Text("Connect") }
            } else {
                OutlinedButton(onClick = {
                    context.startService(Intent(context, MagratheaVpnService::class.java).setAction(MagratheaVpnService.ACTION_STOP))
                    tick++
                }) { Text("Disconnect") }
            }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        // The device features that this app lacks (question 174): the user must update the app.
        s?.let { st -> Mobile.updateNotices(st.toString()) }?.takeIf { it.isNotEmpty() }?.let { notices ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text("Update necessary", style = MaterialTheme.typography.titleMedium)
                    notices.lines().forEach { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            }
        }
        vpn?.let { v ->
            Section("Addresses") { v.list("addresses").forEach { Text(it, fontFamily = FontFamily.Monospace) } }
            if (v.optBoolean("kill_switch") && running) {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        Text("Kill switch", style = MaterialTheme.typography.titleMedium)
                        Text("This network wants all traffic through the exit node. Turn on \"Always-on VPN\" and " +
                            "\"Block connections without VPN\" for Magrathea in the settings of Android.")
                        OutlinedButton(onClick = { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }) {
                            Text("VPN settings")
                        }
                    }
                }
            }
        }
        s?.optJSONObject("exit")?.let { e -> ExitSection(app, e, running) { tick++ } }
        DebugSection(app, running, tick) { tick++ }
        s?.let { st ->
            Section("Tunnels") {
                val t = st.optJSONArray("tunnels")
                if (t == null || t.length() == 0) Text(if (running) "No tunnel yet" else "Not connected")
                for (i in 0 until (t?.length() ?: 0)) {
                    val o = t!!.getJSONObject(i)
                    Text("${o.optString("name")}  ${o.list("overlayAddresses").joinToString(" ")}  ${o.optString("underlayAddress")}",
                        fontFamily = FontFamily.Monospace)
                }
            }
            st.optJSONObject("dns")?.let { d ->
                Section("DNS") {
                    Text(if (d.optString("mode") == "off") "Off: ${d.optString("reason")}"
                    else "Zone ${d.optString("zone")} (${d.optInt("names")} names), mode ${d.optString("mode")}")
                }
            }
            Section("Certificates") {
                val c = st.optJSONArray("certificates")
                for (i in 0 until (c?.length() ?: 0)) {
                    val o = c!!.getJSONObject(i)
                    val until = DateFormat.getDateTimeInstance().format(Date(o.optString("notAfterMs").toLongOrNull() ?: 0))
                    Text("${o.optString("kind")}${if (o.optBoolean("inUse")) " (in use)" else ""}: valid until $until")
                }
            }
        }
        Text("Core ${Mobile.getVersion()}", style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
fun ExitSection(app: MagratheaApp, e: JSONObject, running: Boolean, onChange: () -> Unit) {
    val nodes = e.list("exitNodes")
    if (nodes.isEmpty() || e.optString("mode") == "off") return
    val scope = rememberCoroutineScope()
    var error by remember { mutableStateOf<String?>(null) }
    Section("Exit node") {
        Text("Mode ${e.optString("mode")}. In use: ${e.optString("active").ifEmpty { "none" }}")
        val options = listOf("" to "Default of the network") + nodes.map { it to it } +
            (if (e.optString("mode") != "required") listOf("off" to "Off") else emptyList())
        options.forEach { (value, label) ->
            Row(Modifier.fillMaxWidth().selectable(selected = e.optString("selection") == value, enabled = running, onClick = {
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) { app.core.setExit(value) }
                        error = null
                    } catch (x: Exception) {
                        error = x.message
                    }
                    onChange()
                }
            })) {
                RadioButton(selected = e.optString("selection") == value, onClick = null, enabled = running)
                Text(label, Modifier.padding(start = 8.dp))
            }
        }
        if (!running) Text("Connect to change the exit node.", style = MaterialTheme.typography.bodySmall)
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}

// The debug mode (release 0.17, plan 29): a user with the role debugger reads the state, the network, the logs and
// the metrics of this device until the end; never keys or traffic. The user turns it on here.
@Composable
fun DebugSection(app: MagratheaApp, running: Boolean, tick: Int, onChange: () -> Unit) {
    val scope = rememberCoroutineScope()
    var debug by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var hours by remember { mutableStateOf(4) }
    var mcp by remember { mutableStateOf(false) }
    val scopes = listOf("state", "network", "logs", "metrics")
    val chosen = remember { mutableStateMapOf<String, Boolean>().apply { scopes.forEach { put(it, true) } } }
    LaunchedEffect(tick) {
        while (true) {
            withContext(Dispatchers.IO) {
                debug = try { JSONObject(app.core.debug()) } catch (e: Exception) { null }
            }
            delay(5000)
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
    val d = debug ?: return
    Section("Debug mode") {
        val until = d.optString("untilMs").toLongOrNull() ?: 0L
        val server = d.optString("serverUntilMs").toLongOrNull() ?: 0L
        val fmt = DateFormat.getDateTimeInstance()
        when {
            until > 0 -> {
                Text("On until ${fmt.format(Date(until))}, scopes ${d.list("scopes").joinToString(", ")}" +
                    if (d.optBoolean("mcp")) ", also MCP sessions" else "")
                OutlinedButton(enabled = running, onClick = { run { app.core.setDebug(false, 0, "", false) } }) { Text("Turn off") }
            }
            server > System.currentTimeMillis() -> Text("On until ${fmt.format(Date(server))}: an admin turned it on (a service device).")
            else -> {
                Text("Off. A debugger reads only the data of the scopes, until the end; never keys or traffic.",
                    style = MaterialTheme.typography.bodySmall)
                listOf(1, 4, 24).forEach { h ->
                    Row(Modifier.fillMaxWidth().selectable(selected = hours == h, onClick = { hours = h })) {
                        RadioButton(selected = hours == h, onClick = null)
                        Text("For $h hours", Modifier.padding(start = 8.dp))
                    }
                }
                scopes.forEach { sc ->
                    Row(Modifier.fillMaxWidth().selectable(selected = chosen[sc] == true, onClick = { chosen[sc] = chosen[sc] != true })) {
                        Checkbox(checked = chosen[sc] == true, onCheckedChange = null)
                        Text(sc, Modifier.padding(start = 8.dp))
                    }
                }
                Row(Modifier.fillMaxWidth().selectable(selected = mcp, onClick = { mcp = !mcp })) {
                    Checkbox(checked = mcp || d.optBoolean("mcpAlways"), onCheckedChange = null)
                    Text("Also the queries of MCP sessions (an AI tool)", Modifier.padding(start = 8.dp))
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
        if (!running) Text("Connect to change the debug mode.", style = MaterialTheme.typography.bodySmall)
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}

@Composable
fun Section(title: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        content()
    }
}

fun JSONObject.list(name: String): List<String> {
    val a = optJSONArray(name) ?: return emptyList()
    return List(a.length()) { a.getString(it) }
}
