package io.github.scm2342.magrathea

import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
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
 * TUI and the CLI.
 */
@Composable
fun AdminScreen(app: MagratheaApp, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var devices by remember { mutableStateOf<JSONObject?>(null) }
    var proposals by remember { mutableStateOf<JSONObject?>(null) }
    var review by remember { mutableStateOf<JSONObject?>(null) }
    var result by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableStateOf(0) }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    LaunchedEffect(reload) {
        withContext(Dispatchers.IO) {
            try {
                devices = JSONObject(app.core.devices())
                proposals = JSONObject(app.core.proposals())
                error = null
            } catch (e: Exception) {
                error = e.message
            }
        }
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
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Administration", style = MaterialTheme.typography.headlineSmall)
        OutlinedButton(onClick = onBack) { Text("Back") }
        error?.let { ErrorText(it) }
        result?.let { r ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(r.optString("notice"))
                    r.optString("join_text").takeIf { it.isNotEmpty() }?.let { text ->
                        QrImage(text)
                        Text("Scan it on the new device (the app: \"Scan QR code\"), or share the text:")
                        Text(text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                    OutlinedButton(onClick = { result = null; reload++ }) { Text("Close") }
                }
            }
            return@Column
        }
        review?.let { rv ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(rv.optString("title"), style = MaterialTheme.typography.titleMedium)
                    RiskTag(rv.optString("risk"))
                    rv.optString("note").takeIf { it.isNotEmpty() }?.let { Text(it) }
                    rv.list("lines").forEach { Text(it.trim(), style = MaterialTheme.typography.bodySmall) }
                    val stepUp = rv.optBoolean("step_up")
                    if (stepUp) {
                        Text("A step-up: your password and the TOTP code.")
                        OutlinedTextField(password, { password = it }, Modifier.fillMaxWidth(), label = { Text("Password") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                        OutlinedTextField(code, { code = it }, Modifier.fillMaxWidth(), label = { Text("TOTP code") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(enabled = !busy && (!stepUp || (password.isNotEmpty() && code.isNotEmpty())), onClick = {
                            val p = password
                            val c = code
                            password = ""
                            code = ""
                            run({ app.core.confirm(if (stepUp) p else "", if (stepUp) c else "") }) { result = it; review = null }
                        }) { Text("Confirm") }
                        OutlinedButton(onClick = { review = null; password = ""; code = "" }) { Text("Cancel") }
                    }
                }
            }
            return@Column
        }
        Section("Add a device") {
            Text("A single-use token for one new device of yours, valid 24 hours, as a QR code.")
            Button(enabled = !busy, onClick = { run({ app.core.reviewAddDevice() }) { review = it } }) { Text("Add a device …") }
        }
        Section("Devices that wait") {
            val list = devices?.optJSONArray("devices")
            var shown = 0
            for (i in 0 until (list?.length() ?: 0)) {
                val d = list!!.getJSONObject(i)
                val state = d.optString("state")
                val restricted = d.optBoolean("restricted")
                if (state != "pending" && state != "quarantined" && !restricted) continue
                shown++
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("${d.optString("name")} (${if (restricted) "auto-restricted" else state}), owner ${d.optString("owner")}")
                        d.optString("verification_code").takeIf { it.isNotEmpty() }?.let {
                            CodeText("Verification code", it)
                            Text("Compare it with the code on the new device. Approve only if they are the same.",
                                style = MaterialTheme.typography.bodySmall)
                        }
                        d.optString("presence").takeIf { it.isNotEmpty() }?.let { Text(it) } // release 0.19
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(enabled = !busy, onClick = {
                                run({ app.core.reviewDevice(d.optString("id"), d.optString("name"), true, d.optString("verification_code")) }) { review = it }
                            }) { Text(if (restricted) "Promote …" else "Approve …") }
                            if (!restricted) {
                                OutlinedButton(enabled = !busy, onClick = {
                                    run({ app.core.reviewDevice(d.optString("id"), d.optString("name"), false, "") }) { review = it }
                                }) { Text("Reject …") }
                            }
                        }
                    }
                }
            }
            if (shown == 0) Text("No device waits for an approval.")
        }
        Section("Proposed change sets") {
            val list = proposals?.optJSONArray("proposals")
            if ((list?.length() ?: 0) == 0) Text("No change set waits.")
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
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(enabled = !busy, onClick = { run({ app.core.reviewDecision(p.optString("id"), true) }) { review = it } }) {
                                    Text("Approve …")
                                }
                                OutlinedButton(enabled = !busy, onClick = { run({ app.core.reviewDecision(p.optString("id"), false) }) { review = it } }) {
                                    Text("Reject …")
                                }
                            }
                        } else {
                            Text("You decided already.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        OutlinedButton(onClick = { reload++ }) { Text("Refresh") }
    }
}

/** A QR code of the text (error correction M). */
@Composable
fun QrImage(text: String) {
    val bitmap = remember(text) {
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 4))
        val scale = 8
        val b = Bitmap.createBitmap(m.width * scale, m.height * scale, Bitmap.Config.ARGB_8888)
        for (y in 0 until m.height * scale) for (x in 0 until m.width * scale) {
            b.setPixel(x, y, if (m.get(x / scale, y / scale)) Color.BLACK else Color.WHITE)
        }
        b.asImageBitmap()
    }
    Image(bitmap, contentDescription = "QR code of the join text", Modifier.size(280.dp))
}
