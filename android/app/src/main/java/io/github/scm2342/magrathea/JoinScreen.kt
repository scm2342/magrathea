package io.github.scm2342.magrathea

import android.content.Intent
import android.net.VpnService
import android.net.Uri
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
import androidx.compose.foundation.selection.toggleable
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
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.scm2342.magrathea.mobile.Mobile
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** The fingerprint in groups of 4 hex digits: the user compares it with the administrator. */
fun groups(hex: String) = hex.chunked(4).joinToString(" ")

/**
 * The guided onboarding (plan 40 step d, ADR-0065): the invitation (a QR code, a join file, a pasted text, a link or
 * the domain of the organization) goes to the engine of the Go core, which asks the questions (the network of a
 * domain, the way to join, the name, the confirmation with the fingerprint) and gives the notices (the login at the
 * IdP in the browser, the verification code of an access request). An access request of an earlier start continues.
 */
@Composable
fun JoinScreen(app: MagratheaApp, shared: String, onJoined: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var text by remember(shared) { mutableStateOf(shared) }
    val defaultName = remember { Build.MODEL.lowercase().replace(Regex("[^a-z0-9-]+"), "-").trim('-').take(63) }
    var started by remember { mutableStateOf(false) }
    var question by remember { mutableStateOf<JSONObject?>(null) }
    val notices = remember { mutableStateListOf<JSONObject>() }
    var result by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var scanning by remember { mutableStateOf(false) }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { u ->
            scope.launch {
                readJoinFile(context.contentResolver, u).onSuccess { text = it }.onFailure { error = it.message }
            }
        }
    }
    fun start(input: String) {
        error = null
        notices.clear()
        question = null
        result = null
        try {
            app.core.onboardStart(input, defaultName)
            started = true
        } catch (e: Exception) {
            error = e.message
        }
    }
    // Question 276: an access request of an earlier start continues at once.
    LaunchedEffect(Unit) {
        if (shared.isBlank() && withContext(Dispatchers.IO) { app.core.onboardPending() }) start("")
    }
    LaunchedEffect(started) {
        var seq = 0L
        while (started) {
            val st = try {
                JSONObject(withContext(Dispatchers.IO) { app.core.onboardWait(seq, 25000) })
            } catch (e: Exception) {
                error = e.message
                started = false
                break
            }
            seq = st.optLong("seq")
            st.optJSONArray("notices")?.let { a ->
                for (i in 0 until a.length()) {
                    val n = a.getJSONObject(i)
                    notices.add(n)
                    // The login at the IdP: the browser (the core asks the node until the login is complete).
                    if (n.optString("url").isNotEmpty() && n.optString("code").isEmpty()) {
                        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(n.optString("url")))) }
                    }
                }
            }
            question = st.optJSONObject("question")
            if (st.optBoolean("done")) {
                if (st.optString("error").isNotEmpty()) error = st.optString("error") else result = st.optJSONObject("result")
                started = false
            }
        }
    }
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Join a network", style = MaterialTheme.typography.headlineSmall)
        // Release 0.34: Android started the VPN before the join ("Always-on VPN" stays after "Clear storage").
        if (app.startedWithoutNetwork) {
            WarningCard("Other apps may have no internet") {
                Text("Android started the VPN of Magrathea, but this phone has not joined a network. When \"Block " +
                    "connections without VPN\" is on for Magrathea, other apps have no internet until the join and " +
                    "\"Connect\". The join itself works. Android keeps the setting after \"Clear storage\".")
                OutlinedButton(onClick = { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }) {
                    Text("VPN settings")
                }
            }
        }
        for (n in notices) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(n.optString("text"))
                    val url = n.optString("url")
                    if (url.isNotEmpty()) {
                        OutlinedButton(onClick = {
                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
                        }) { Text(if (n.optString("code").isEmpty()) "Open the login page" else "Open $url") }
                    }
                    if (n.optString("code").isNotEmpty()) CodeText("Code", n.optString("code"))
                }
            }
        }
        result?.let { r ->
            StatusLine(Icons.Connected, "Joined. State: ${r.optString("state")}.")
            if (r.optString("verificationCode").isNotEmpty()) CodeText("Verification code", r.optString("verificationCode"))
            Text("Next: \"Connect\" on the Home tab. Android asks for the VPN permission once.",
                style = MaterialTheme.typography.bodySmall)
            Button(onClick = onJoined) { Text("Continue") }
            return@Column
        }
        error?.let { ErrorText(it) }
        val q = question
        if (started && q != null) {
            GuidedQuestion(q) { answer ->
                question = null
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) { app.core.onboardAnswer(q.getLong("id"), answer) }
                    } catch (e: Exception) {
                        error = e.message
                    }
                }
            }
            OutlinedButton(onClick = { app.core.onboardCancel(); started = false }) { Text("Cancel") }
            return@Column
        }
        if (started) {
            Text("…", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = { app.core.onboardCancel(); started = false }) { Text("Cancel") }
            return@Column
        }
        Text("Scan the QR code of your administrator, open the join file, or enter the invitation or the domain of " +
            "your organization.")
        if (scanning) {
            QrScanner(accept = { app.core.scanAccepted(it) }, onResult = { text = it; scanning = false; start(it) },
                onCancel = { scanning = false })
            return@Column
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { scanning = true }) { Text("Scan QR code") }
            OutlinedButton(onClick = { open.launch(arrayOf("*/*")) }) { Text("Open join file") }
        }
        OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Invitation or domain") }, minLines = 2)
        Button(enabled = text.isNotBlank(), onClick = { start(text.trim()) }) { Text("Continue") }
    }
}

/** A question of the engine: the details (the fingerprint), the choices or a text field. */
@Composable
fun GuidedQuestion(q: JSONObject, onAnswer: (String) -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            q.optJSONArray("detail")?.let { d ->
                for (i in 0 until d.length()) Text(d.getString(i), fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall)
            }
            Text(q.optString("text"), style = MaterialTheme.typography.titleMedium)
            val choices = q.optJSONArray("choices")
            if (choices != null && choices.length() > 0) {
                var selected by remember(q.optLong("id")) { mutableStateOf(q.optString("default")) }
                for (i in 0 until choices.length()) {
                    val c = choices.getJSONObject(i)
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .selectable(selected == c.optString("value"), role = Role.RadioButton,
                                onClick = { selected = c.optString("value") }),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected == c.optString("value"), onClick = null)
                        Text(c.optString("label"), Modifier.padding(start = 8.dp))
                    }
                }
                Button(onClick = { onAnswer(selected) }) { Text("Continue") }
            } else {
                var value by remember(q.optLong("id")) { mutableStateOf("") }
                OutlinedTextField(value, { value = it }, Modifier.fillMaxWidth(),
                    placeholder = { Text(q.optString("default")) })
                Button(onClick = { onAnswer(value) }) { Text("Continue") }
            }
        }
    }
}
