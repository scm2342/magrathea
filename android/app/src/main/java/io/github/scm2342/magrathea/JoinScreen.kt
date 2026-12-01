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
    var compared by remember(text) { mutableStateOf(false) }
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
        // A flow of three steps (the Android design, option B): the invitation, the network, the verification code.
        val step = when {
            result != null -> "Step 3 of 3: the verification code"
            peek != null -> "Step 2 of 3: check the network"
            else -> "Step 1 of 3: get the invitation"
        }
        Text(step, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.primary)
        result?.let { r ->
            StatusLine(Icons.Connected, "Joined. State: ${r.optString("state")}.")
            CodeText("Verification code", r.optString("verification_code"))
            Text("Compare the code with the administrator if they ask for it.")
            Text("Next: \"Connect\" on the Home tab. Android asks for the VPN permission once.",
                style = MaterialTheme.typography.bodySmall)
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
                    CodeText("Fingerprint", groups(p.optString("fingerprint")))
                    StatusLine(Icons.Info, "Compare the fingerprint with your administrator before you join.")
                }
            }
            // A reminder, not a lock: "Join" stays enabled (the design); the core checks the fingerprint of the text.
            Row(
                Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    .toggleable(value = compared, role = Role.Checkbox, onValueChange = { compared = it }),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(checked = compared, onCheckedChange = null)
                Text("The fingerprint is the same as the one of my administrator", Modifier.padding(start = 8.dp))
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
        error?.let { ErrorText(it) }
    }
}

