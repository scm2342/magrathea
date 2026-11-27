package io.github.scm2342.magrathea

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

/** The user of this device (plans/13): the first credentials, the login (password and TOTP), the logout. */
@Composable
fun AccountScreen(app: MagratheaApp, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var who by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableStateOf(0) }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var recovery by remember { mutableStateOf(false) }
    var totp by remember { mutableStateOf<JSONObject?>(null) }
    var codes by remember { mutableStateOf<List<String>>(emptyList()) }
    fun run(op: () -> Unit) {
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { op() }
                error = null
                password = ""
                code = ""
            } catch (e: Exception) {
                error = e.message
            }
            busy = false
            reload++
        }
    }
    LaunchedEffect(reload) {
        try {
            who = JSONObject(withContext(Dispatchers.IO) { app.core.whoAmI() })
        } catch (e: Exception) {
            error = e.message
        }
    }
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Account", style = MaterialTheme.typography.headlineSmall)
        OutlinedButton(onClick = onBack) { Text("Back") }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        if (codes.isNotEmpty()) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text("Recovery codes", style = MaterialTheme.typography.titleMedium)
                    Text("Each code works once, instead of a TOTP code. Write them down and keep them offline.")
                    codes.forEach { Text(it, fontFamily = FontFamily.Monospace) }
                    OutlinedButton(onClick = { codes = emptyList() }) { Text("I wrote them down") }
                }
            }
        }
        val w = who ?: return@Column
        Text("User: ${w.optString("login")} (${w.optJSONArray("roles")?.let { r -> List(r.length()) { r.getString(it) }.joinToString(", ") } ?: ""})")
        val session = w.optJSONObject("session")
        val passwordField = @Composable { label: String ->
            OutlinedTextField(password, { password = it }, Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        }
        when {
            !w.optBoolean("hasCredentials") -> {
                Text("Set up your credentials: a password and a TOTP code of an authenticator app.")
                val t = totp
                if (t == null) {
                    Button(enabled = !busy, onClick = { run { totp = JSONObject(app.core.newTOTP()) } }) { Text("Start") }
                } else {
                    Text("1. Add the account to your authenticator app:")
                    OutlinedButton(onClick = {
                        try {
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(t.optString("uri"))))
                        } catch (e: ActivityNotFoundException) {
                            error = "No authenticator app for otpauth: links. Type the secret into the app."
                        }
                    }) { Text("Open the authenticator app") }
                    Text("Or type the secret:")
                    Text(t.optString("secret").chunked(4).joinToString(" "), fontFamily = FontFamily.Monospace)
                    Text("2. A new password (12 characters or more) and the code of the app:")
                    passwordField("New password")
                    CodeField(code) { code = it }
                    Button(enabled = !busy && password.isNotEmpty() && code.isNotEmpty(), onClick = {
                        val p = password
                        val c = code
                        run {
                            codes = JSONArray(app.core.setCredentials("setup", p, c)).let { a -> List(a.length()) { a.getString(it) } }
                            totp = null
                        }
                    }) { Text("Set up") }
                }
            }
            session == null -> {
                Text("Log in with your password and a TOTP code.")
                passwordField("Password")
                if (recovery) {
                    OutlinedTextField(code, { code = it }, Modifier.fillMaxWidth(), label = { Text("Recovery code") }, singleLine = true)
                } else {
                    CodeField(code) { code = it }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(enabled = !busy && password.isNotEmpty() && code.isNotEmpty(), onClick = {
                        val p = password
                        val c = code
                        val r = recovery
                        run { if (r) app.core.login(p, "", c) else app.core.login(p, c, "") }
                    }) { Text("Log in") }
                    OutlinedButton(onClick = { recovery = !recovery; code = "" }) {
                        Text(if (recovery) "Use a TOTP code" else "Use a recovery code")
                    }
                }
            }
            else -> {
                val until = DateFormat.getDateTimeInstance().format(Date(session.optString("expiresMs").toLongOrNull() ?: 0))
                Text("Logged in until $until.")
                OutlinedButton(enabled = !busy, onClick = { run { app.core.logout() } }) { Text("Log out") }
                Text("New recovery codes (the old codes stop):")
                OutlinedButton(enabled = !busy, onClick = {
                    run { codes = JSONArray(app.core.setCredentials("recovery", "", "")).let { a -> List(a.length()) { a.getString(it) } } }
                }) { Text("Make new recovery codes") }
            }
        }
    }
}

@Composable
private fun CodeField(code: String, onChange: (String) -> Unit) {
    OutlinedTextField(code, { v -> onChange(v.filter { it.isDigit() }.take(6)) }, Modifier.fillMaxWidth(), label = { Text("TOTP code") },
        singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword))
}
