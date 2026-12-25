package io.github.scm2342.magrathea

import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.activity.compose.BackHandler
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * The admin functions of the app (release 0.17, plan 29, question 134): the devices that wait for an approval, the
 * proposed change sets, and "add device". Each change shows the review of the server node first; the confirmation
 * needs the password and the TOTP code when the risk class needs a step-up. The policy stays in the web GUI, the
 * TUI and the CLI. The Admin tab shows it for the roles owner, admin and approver; addOnly: only "add a device"
 * (Settings, for the other users).
 */
@Composable
fun AdminScreen(app: MagratheaApp, model: AppModel, addOnly: Boolean = false, onBack: (() -> Unit)? = null) {
    val scope = rememberCoroutineScope()
    var devices by remember { mutableStateOf<JSONObject?>(null) }
    var proposals by remember { mutableStateOf<JSONObject?>(null) }
    // ANDROID-01: the review, its verb and the result (the QR code of a join token) are in the model: a rotation does
    // not lose them.
    var review by model::adminReview
    // The verb of the button that opened the review: the label of the confirmation button.
    var verb by model::adminVerb
    var result by model::adminResult
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(false) } // ANDROID-06: the lists load
    var reload by remember { mutableStateOf(0) }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var part by rememberSaveable { mutableStateOf("devices") }
    // Release 0.27: a login on a device of another user can only read (the node says why; it refuses the changes).
    var readOnly by remember { mutableStateOf("") }
    // ANDROID-21: the QR code of a token shows only one time: "Close" asks first.
    var confirmClose by remember { mutableStateOf(false) }
    fun close() {
        if (result?.optString("join_text")?.isNotEmpty() == true) {
            confirmClose = true
        } else {
            result = null
            reload++
        }
    }
    BackHandler(enabled = review != null || result != null) {
        review = null
        password = ""
        code = ""
        if (result != null) close()
    }
    if (confirmClose) {
        AlertDialog(
            onDismissRequest = { confirmClose = false },
            title = { Text("Close the QR code?") },
            text = { ScrollText("The QR code and the text of the token do not show again. Without them, the token " +
                "is lost: make a new one for the new device.") },
            confirmButton = { TextButton(onClick = { confirmClose = false; result = null; reload++ }) { Text("Close") } },
            dismissButton = { TextButton(onClick = { confirmClose = false }) { Text("Cancel") } },
        )
    }
    LaunchedEffect(reload) {
        withContext(Dispatchers.IO) {
            readOnly = try { JSONObject(app.core.whoAmI()).optString("readOnlyReason") } catch (_: Exception) { "" }
        }
        if (addOnly) return@LaunchedEffect
        loading = true
        withContext(Dispatchers.IO) {
            try {
                devices = JSONObject(app.core.devices())
                proposals = JSONObject(app.core.proposals())
                error = null
            } catch (e: Exception) {
                error = e.message
            }
        }
        loading = false
    }
    fun run(op: () -> String, then: (JSONObject) -> Unit) {
        busy = true
        scope.launch {
            try {
                val r = withContext(Dispatchers.IO) { op() }
                then(JSONObject(r))
                error = null
            } catch (e: Exception) {
                error = e.message
            }
            busy = false
        }
    }
    fun openReview(v: String, op: () -> String) = run(op) { review = it; verb = v }
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenHeader(if (addOnly) "Add a device" else "Admin", onBack)
        error?.let { ErrorText(it) }
        if (busy) Busy(ASKING)
        result?.let { r ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(r.optString("notice"))
                    r.optString("join_text").takeIf { it.isNotEmpty() }?.let { text ->
                        SecureScreen() // question 337: the QR code and the text of a join token
                        QrImage(text)
                        Text("Scan it on the new device (the app: \"Scan QR code\"). Or enter this text on the new device:")
                        Text(text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(onClick = { close() }) { Text("Close") }
                }
            }
            return@Column
        }
        review?.let { rv ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(rv.optString("title"), style = MaterialTheme.typography.titleMedium)
                    RiskTag(rv.optString("risk"))
                    Text("The review of the server node:", style = MaterialTheme.typography.labelMedium)
                    rv.optString("note").takeIf { it.isNotEmpty() }?.let { Text(it) }
                    rv.list("lines").forEach { Text(it.trim(), style = MaterialTheme.typography.bodySmall) }
                    val stepUp = rv.optBoolean("step_up")
                    if (stepUp) {
                        StatusLine(Icons.Person, "A step-up: confirm it is you with your password and the TOTP code.")
                        OutlinedTextField(password, { password = it }, Modifier.fillMaxWidth(), label = { Text("Password") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                        CodeField(code) { code = it } // ANDROID-21: 6 digits, as in Account
                    }
                    WrapRow {
                        Button(enabled = !busy && (!stepUp || (password.isNotEmpty() && code.isNotEmpty())), onClick = {
                            val p = password
                            val c = code
                            password = ""
                            code = ""
                            run({ app.core.confirm(if (stepUp) p else "", if (stepUp) c else "") }) { result = it; review = null }
                        }, colors = if (rv.optString("risk") in listOf("high", "critical")) {
                            ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError)
                        } else ButtonDefaults.buttonColors()) { Text(verb.ifEmpty { "Confirm" }) }
                        OutlinedButton(onClick = { review = null; password = ""; code = "" }) { Text("Cancel") }
                    }
                }
            }
            return@Column
        }
        if (readOnly.isNotEmpty()) Card(Modifier.fillMaxWidth()) {
            Text("Read only. $readOnly", Modifier.padding(12.dp))
        }
        val addDevice = @Composable {
            Section("Add a device") {
                Text("A single-use token for one new device of yours, valid 24 hours, as a QR code.")
                Button(enabled = !busy && readOnly.isEmpty(), onClick = { openReview("Make the token") { app.core.reviewAddDevice() } }) {
                    Text("Add a device …")
                }
            }
        }
        if (addOnly) {
            addDevice()
            return@Column
        }
        val waiting = devices?.optJSONArray("devices")?.let { a ->
            List(a.length()) { a.getJSONObject(it) }.count { d ->
                d.optString("state") == "pending" || d.optString("state") == "quarantined" || d.optBoolean("restricted") ||
                    d.optBoolean("confirm_idle")
            }
        } ?: 0
        val open = proposals?.optJSONArray("proposals")?.let { a -> List(a.length()) { a.getJSONObject(it) }.count { it.optBoolean("waits") } } ?: 0
        // The two lists of the tab: a segmented button with the number of the items that wait.
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            listOf("devices" to "Devices $waiting", "changes" to "Changes $open").forEachIndexed { i, (k, label) ->
                SegmentedButton(selected = part == k, onClick = { part = k }, shape = SegmentedButtonDefaults.itemShape(i, 2)) {
                    Text(label)
                }
            }
        }
        if (part == "devices") Section("Devices that wait") {
            // ANDROID-06: no "nothing waits" before the answer: a wrong "nothing to do" for an approver.
            if (devices == null && loading) Busy(ASKING)
            val list = devices?.optJSONArray("devices")
            var shown = 0
            for (i in 0 until (list?.length() ?: 0)) {
                val d = list!!.getJSONObject(i)
                val state = d.optString("state")
                val restricted = d.optBoolean("restricted")
                val confirmIdle = d.optBoolean("confirm_idle") // release 0.28: an idle service device
                if (state != "pending" && state != "quarantined" && !restricted && !confirmIdle) continue
                shown++
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("${d.optString("name")} (${if (restricted) "auto-restricted" else state}), owner ${d.optString("owner")}")
                        d.optString("idle").takeIf { it.isNotEmpty() }?.let { Text(it) }
                        d.optString("verification_code").takeIf { it.isNotEmpty() }?.let {
                            CodeText("Verification code", it)
                            Text("Compare it with the code on the new device. Approve only if they are the same.",
                                style = MaterialTheme.typography.bodySmall)
                        }
                        d.optString("presence").takeIf { it.isNotEmpty() }?.let { Text(it) } // release 0.19
                        d.optString("kill_switch").takeIf { it.isNotEmpty() }?.let { Text("Kill switch: $it") } // release 0.35
                        d.optString("firewall").takeIf { it.isNotEmpty() }?.let { Text("Firewall: $it") } // release 0.41
                        d.optString("overlaps").takeIf { it.isNotEmpty() }?.let { Text("Routes: $it") } // questions 534, 535
                        if (confirmIdle && state == "active" && !restricted) Row {
                            Button(enabled = !busy && readOnly.isEmpty(), onClick = {
                                openReview("Confirm the device") { app.core.reviewConfirmDevice(d.optString("id"), d.optString("name")) }
                            }) { Text("Confirm …") }
                        } else WrapRow {
                            Button(enabled = !busy && readOnly.isEmpty(), onClick = {
                                openReview(if (restricted) "Promote" else "Approve") {
                                    app.core.reviewDevice(d.optString("id"), d.optString("name"), true, d.optString("verification_code"))
                                }
                            }) { Text(if (restricted) "Promote …" else "Approve …") }
                            if (!restricted) {
                                OutlinedButton(enabled = !busy && readOnly.isEmpty(), onClick = {
                                    openReview("Reject") { app.core.reviewDevice(d.optString("id"), d.optString("name"), false, "") }
                                }) { Text("Reject …") }
                            }
                        }
                    }
                }
            }
            if (shown == 0 && devices != null) Text("No device waits for an approval or a confirmation.")
        }
        if (part == "changes") Section("Proposed change sets") {
            val list = proposals?.optJSONArray("proposals")
            if (proposals == null && loading) Busy(ASKING)
            if (proposals != null && (list?.length() ?: 0) == 0) Text("No change set waits.")
            for (i in 0 until (list?.length() ?: 0)) {
                val p = list!!.getJSONObject(i)
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("${p.optString("id")} by ${p.optString("author")}" +
                            p.optString("origin").let { if (it.isEmpty()) "" else " ($it)" })
                        RiskTag(p.optString("risk"))
                        p.list("operations").forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                        p.list("lines").forEach { Text(it.trim(), style = MaterialTheme.typography.bodySmall) }
                        if (p.optBoolean("waits")) {
                            WrapRow {
                                Button(enabled = !busy && readOnly.isEmpty(), onClick = { openReview("Approve") { app.core.reviewDecision(p.optString("id"), true) } }) {
                                    Text("Approve …")
                                }
                                OutlinedButton(enabled = !busy && readOnly.isEmpty(), onClick = { openReview("Reject") { app.core.reviewDecision(p.optString("id"), false) } }) {
                                    Text("Reject …")
                                }
                            }
                        } else {
                            Text(if (p.optBoolean("own")) "Your proposal: it waits for other approvals." else "You decided already.",
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        // The lists that wait come first; "Add a device" after them.
        addDevice()
        OutlinedButton(enabled = !loading, onClick = { reload++ }) { Text("Refresh") }
        WebGuiEntry(model, row = false) // plan 46 §3.1
    }
}

/**
 * A QR code of the text (error correction M). One pixel for each module (ANDROID-04: no setPixel for each pixel of a
 * large bitmap); the image scales it without a filter. ANDROID-16: the size follows the width of the screen, at most
 * 320 dp, so that a narrow screen or a large display size does not cut the code.
 */
@Composable
fun QrImage(text: String) {
    val bitmap = remember(text) {
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 4))
        val pixels = IntArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) Color.BLACK else Color.WHITE }
        Bitmap.createBitmap(pixels, m.width, m.height, Bitmap.Config.ARGB_8888).asImageBitmap()
    }
    Image(bitmap, contentDescription = "QR code of the join text",
        Modifier.widthIn(max = 320.dp).fillMaxWidth().aspectRatio(1f), filterQuality = FilterQuality.None)
}
