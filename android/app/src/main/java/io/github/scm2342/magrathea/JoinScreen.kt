package io.github.scm2342.magrathea

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.BackHandler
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
import androidx.compose.foundation.text.KeyboardOptions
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
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** The fingerprint in groups of 4 hex digits: the user compares it with your admin. */
fun groups(hex: String) = hex.chunked(4).joinToString(" ")

/**
 * The guided onboarding (plan 40 step d, ADR-0065): the invitation (a QR code, a join file, a pasted text, a link or
 * the domain of the organization) goes to the engine of the Go core, which asks the questions (the network of a
 * domain, the way to join, the name, the confirmation with the fingerprint) and gives the notices (the login at the
 * IdP in the browser, the verification code of an access request). An access request of an earlier start continues.
 *
 * The engine lives in the core, longer than the activity: after a rotation or a stop in the background, the screen
 * reads the state of the engine again (all notices, the open question, the result). started and seen are saved.
 */
@Composable
fun JoinScreen(app: MagratheaApp, shared: String, onJoined: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var text by rememberSaveable(shared) { mutableStateOf(shared) }
    val defaultName = remember { Build.MODEL.lowercase().replace(Regex("[^a-z0-9-]+"), "-").trim('-').take(63) }
    // An engine is on the screen: it runs, or it gave its result (until "Continue" or "Cancel").
    var started by rememberSaveable { mutableStateOf(false) }
    // The last notice that the screen showed: a new screen opens the login page only for newer notices.
    var seen by rememberSaveable { mutableLongStateOf(0L) }
    var question by remember { mutableStateOf<JSONObject?>(null) }
    val notices = remember { mutableStateListOf<JSONObject>() }
    var result by remember { mutableStateOf<JSONObject?>(null) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    // Back in the scanner closes the scanner, not the app.
    BackHandler(enabled = scanning) { scanning = false }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { u ->
            scope.launch {
                readJoinFile(context.contentResolver, u).onSuccess { text = it }.onFailure { error = it.message }
            }
        }
    }
    // ANDROID-04: the calls of the core off the main thread (they take the lock of the core).
    fun start(input: String) {
        error = null
        notices.clear()
        question = null
        result = null
        scope.launch {
            try {
                withContext(Dispatchers.IO) { app.core.onboardStart(input, defaultName) }
                seen = 0L
                started = true
            } catch (e: Exception) {
                error = e.message
            }
        }
    }
    fun cancel() {
        started = false
        scope.launch { withContext(Dispatchers.IO) { app.core.onboardCancel() } }
    }
    // Question 276: an access request of an earlier start continues at once.
    LaunchedEffect(Unit) {
        if (!started && shared.isBlank() && withContext(Dispatchers.IO) { app.core.onboardPending() }) start("")
    }
    LaunchedEffect(started) {
        // From 0: a new screen gets all notices again.
        notices.clear()
        var seq = 0L
        while (started) {
            val st = try {
                JSONObject(withContext(Dispatchers.IO) { app.core.onboardWait(seq, 25000) })
            } catch (e: CancellationException) {
                throw e // a new value of started: the next effect continues
            } catch (e: Exception) {
                // The engine stopped with the app (Android ended it in the background): the start form again, with
                // the text of the user.
                if (seq != 0L || e.message?.contains("no guided onboarding runs") != true) error = e.message
                started = false
                break
            }
            seq = st.optLong("seq")
            st.optJSONArray("notices")?.let { a ->
                for (i in 0 until a.length()) {
                    val n = a.getJSONObject(i)
                    notices.add(n)
                    // The login at the IdP: a Custom Tab (the core asks the node until the login is complete).
                    if (n.optLong("seq") > seen && n.optString("url").isNotEmpty() && n.optString("code").isEmpty()) {
                        openLoginPage(context, n.optString("url"))
                    }
                    seen = maxOf(seen, n.optLong("seq"))
                }
            }
            question = st.optJSONObject("question")
            if (st.optBoolean("done")) {
                if (st.optString("error").isNotEmpty()) {
                    error = st.optString("error")
                    started = false
                } else {
                    // started stays: a new screen reads the result again.
                    result = st.optJSONObject("result")
                }
                break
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
                            openLoginPage(context, url)
                        }) { Text(if (n.optString("code").isEmpty()) "Open the login page" else "Open $url") }
                    }
                    if (n.optString("code").isNotEmpty()) {
                        CodeText(if (n.optString("step") == "result") "Verification code" else "Code", n.optString("code"))
                    }
                }
            }
        }
        result?.let { r ->
            // The result notice above says the state in words and shows the verification code.
            Text(joinNextStep(r.optString("state")), style = MaterialTheme.typography.bodySmall)
            Button(onClick = { started = false; onJoined() }) { Text("Continue") }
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
            OutlinedButton(onClick = { cancel() }) { Text("Cancel") }
            return@Column
        }
        if (started) {
            Busy("Joining the network …") // ANDROID-06: a progress indicator with a text, also for TalkBack
            OutlinedButton(onClick = { cancel() }) { Text("Cancel") }
            return@Column
        }
        Text("Scan the QR code of your admin, open the join file, or enter the invitation or the domain of " +
            "your organization.")
        if (scanning) {
            QrScanner(accept = { app.core.scanAccepted(it) }, onResult = { text = it; scanning = false; start(it) },
                onCancel = { scanning = false })
            return@Column
        }
        WrapRow {
            Button(onClick = { scanning = true }) { Text("Scan QR code") }
            OutlinedButton(onClick = { open.launch(arrayOf("*/*")) }) { Text("Open join file") }
        }
        OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Invitation or domain") }, minLines = 2,
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false)) // ANDROID-13: no corrections of a domain
        Button(enabled = text.isNotBlank(), onClick = { start(text.trim()) }) { Text("Continue") }
    }
}

/** The next step after the join: an active (or auto-restricted) device connects; else an admin approves first. */
fun joinNextStep(state: String): String = when (state) {
    "active", "auto_restricted", "auto-restricted" ->
        "Next: \"Connect\" on the Home tab. Android asks for the VPN permission once."
    else -> "Next: tell your admin the verification code. Then \"Connect\" on the Home tab. Android asks " +
        "for the VPN permission once."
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
                var selected by rememberSaveable(q.optLong("id")) { mutableStateOf(q.optString("default")) }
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
                var value by rememberSaveable(q.optLong("id")) { mutableStateOf("") }
                // ANDROID-13: a label for TalkBack; no corrections of a domain or a device name.
                OutlinedTextField(value, { value = it }, Modifier.fillMaxWidth(), label = { Text("Your answer") },
                    placeholder = { Text(q.optString("default")) },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
                Button(onClick = { onAnswer(value) }) { Text("Continue") }
            }
        }
    }
}
