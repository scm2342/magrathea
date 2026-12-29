package io.github.scm2342.magrathea

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * "Forget network" (release 0.33, plan 41 §2.2): the user types the name of the network and unlocks the phone (PIN,
 * pattern or biometric). The core sends the self-revocation and deletes the state and the Keystore keys. When no
 * server node takes it, a second question deletes the network on this phone only, and the app shows the text for an
 * admin (magrathea admin device left).
 */
@Composable
fun ForgetScreen(app: MagratheaApp, model: AppModel, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val network = model.status?.optString("networkName") ?: ""
    var typed by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var offer by remember { mutableStateOf<JSONObject?>(null) } // the answer without a node: the second question

    fun forget(localOnly: Boolean) {
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { JSONObject(app.core.forget(typed.trim(), localOnly)) }
            }
            busy = false
            result.onFailure { error = it.message }
            result.onSuccess { res ->
                if (res.optBoolean("deleted")) {
                    offer = null
                    deleteShareCopies(context) // S-653: the shared copies of the capture and of the logs go too
                    // The core stopped; the VPN service gives up its TUN. The app shows the join.
                    context.startService(Intent(context, MagratheaVpnService::class.java)
                        .setAction(MagratheaVpnService.ACTION_STOP))
                    model.enrolled = false
                } else {
                    offer = res
                }
            }
        }
    }

    offer?.let { res ->
        AlertDialog(
            onDismissRequest = { offer = null },
            title = { Text("The revocation was not sent") },
            text = {
                // ANDROID-16: the text scrolls, so that "Copy the text" and the buttons stay on the screen with a large
                // font.
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(res.optString("error"))
                    Text("Delete the network on this phone only? The device stays in the network until an admin " +
                        "revokes it. Give this text to an admin of the network. It stays valid: whoever sends it " +
                        "revokes this phone, also later; keep it private while you keep the phone.")
                    SelectionContainer {
                        Text(res.optString("statement"), fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall)
                    }
                    TextButton(onClick = { copy(context, res.optString("statement")) }) { Text("Copy the text") }
                }
            },
            confirmButton = { TextButton(onClick = { forget(true) }, enabled = !busy) { Text("Delete on this phone") } },
            dismissButton = { TextButton(onClick = { offer = null }) { Text("Cancel") } },
        )
    }

    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenHeader("Forget network", onBack)
        Text("The device is revoked in the network $network, and the app deletes its keys, certificates and " +
            "configuration. A new join is necessary to use a network again.")
        // Release 0.34: the switch of Android stays after "Forget network".
        Mobile.disconnectNotice(model.block).takeIf { it.isNotEmpty() }?.let { text ->
            WarningCard("Other apps will have no internet") {
                Text(text)
                OutlinedButton(onClick = { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }) {
                    Text("VPN settings")
                }
            }
        }
        OutlinedTextField(value = typed, onValueChange = { typed = it }, label = { Text("Type the name of the network") },
            singleLine = true, modifier = Modifier.fillMaxWidth())
        error?.let { ErrorText(it) }
        if (busy) Busy("Sending the revocation to the server nodes …") // ANDROID-06
        Button(
            onClick = {
                error = null
                unlock(context, "Forget network", "Unlock to remove this phone from its network",
                    onOk = { forget(false) }, onError = { error = it })
            },
            enabled = !busy && typed.trim() == network && network.isNotEmpty(),
            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Forget network") }
    }
}

/**
 * The lock of the phone (plan 41 §2.2): BiometricPrompt with the device credential. A phone without a screen lock
 * has nothing to ask: the typed name is the guard.
 */
fun unlock(context: Context, title: String, subtitle: String, onOk: () -> Unit, onError: (String) -> Unit) {
    val auth = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
    val bm = context.getSystemService(BiometricManager::class.java)
    if (bm?.canAuthenticate(auth) == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED) {
        onOk()
        return
    }
    BiometricPrompt.Builder(context)
        .setTitle(title)
        .setSubtitle(subtitle)
        .setAllowedAuthenticators(auth)
        .build()
        .authenticate(CancellationSignal(), context.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onOk()
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onError(errString.toString())
        })
}

private fun copy(context: Context, text: String) {
    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Magrathea", text))
}
