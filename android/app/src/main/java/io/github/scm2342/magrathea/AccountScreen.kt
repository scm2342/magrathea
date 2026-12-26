package io.github.scm2342.magrathea

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import io.github.scm2342.magrathea.mobile.IdpLoginListener
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date

/** The user of this device (plans/13): the first credentials, the login (password and TOTP, or the IdP), the logout. */
/** The minimum length of a new password in bytes (internal/credential MinPassword). */
private const val MIN_PASSWORD = 12

@Composable
fun AccountScreen(app: MagratheaApp, model: AppModel, onChange: () -> Unit = {}, onBack: () -> Unit) {
    SecureScreen() // question 337: the TOTP secret and the recovery codes
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var who by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableStateOf(0) }
    var password by remember { mutableStateOf("") }
    var password2 by remember { mutableStateOf("") } // ANDROID-08: the new password again
    var code by remember { mutableStateOf("") }
    var recovery by remember { mutableStateOf(false) }
    // ANDROID-01: the TOTP secret and the recovery codes are in the model: a rotation does not lose them.
    var totp by model::totpSetup
    var codes by model::recoveryCodes
    var setupAnyway by remember { mutableStateOf(false) }
    fun run(op: () -> Unit) {
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { op() }
                error = null
                password = ""
                password2 = ""
                code = ""
            } catch (e: Exception) {
                error = e.message
            }
            busy = false
            reload++
            onChange()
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
        ScreenHeader("Account", onBack)
        error?.let { ErrorText(it) }
        if (busy) Busy(ASKING) // ANDROID-06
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
        val w = who
        if (w == null) {
            if (error == null) Busy(ASKING)
            return@Column
        }
        Text("User: ${w.optString("login")} (${w.optJSONArray("roles")?.let { r -> List(r.length()) { r.getString(it) }.joinToString(", ") } ?: ""})")
        val session = w.optJSONObject("session")
        val passwordField = @Composable { label: String ->
            OutlinedTextField(password, { password = it }, Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        }
        // Question 350 and 352 (release 0.36): a user of an IdP logs in with the IdP (a Custom Tab, not the WebView);
        // with oidc.local_credentials refused, there is no setup of a password and TOTP for such a user; a user without
        // a role needs no login on this device.
        val idp = w.optString("idpAccount")
        val refused = idp.isNotEmpty() && w.optString("localCredentials") == "refused"
        val roles = w.optJSONArray("roles")?.length() ?: 0
        // Plan 68 §4.8: "Log in" also while the login session is valid, when the network access is in the warning or
        // ended. A full login confirms this device; the result shows below the button.
        val access = model.notices.access
        val again = session != null && access.login
        if (again) {
            WarningCard(if (access.short || access.state == NetworkAccess.ENDED) "Network access" else "Confirm this device") {
                Text(access.text)
            }
        }
        if ((session == null || again) && idp.isNotEmpty()) {
            Button(enabled = !busy, onClick = {
                val listener = object : IdpLoginListener {
                    override fun open(url: String) {
                        Handler(Looper.getMainLooper()).post {
                            if (!openLoginPage(context, url)) {
                                error = "No browser for the login with $idp."
                                app.core.cancelIdpLogin()
                            }
                        }
                    }
                }
                run { app.core.loginIdp(idp, listener); model.afterLogin() }
            }) { Text("Log in with $idp") }
            if (busy) {
                OutlinedButton(onClick = { app.core.cancelIdpLogin() }) { Text("Cancel the login") }
            }
        }
        val loginForm = @Composable {
            passwordField("Password")
            if (recovery) {
                OutlinedTextField(code, { code = it }, Modifier.fillMaxWidth(), label = { Text("Recovery code") }, singleLine = true)
            } else {
                CodeField(code) { code = it }
            }
            WrapRow {
                Button(enabled = !busy && password.isNotEmpty() && code.isNotEmpty(), onClick = {
                    val p = password
                    val c = code
                    val r = recovery
                    run {
                        if (r) app.core.login(p, "", c) else app.core.login(p, c, "")
                        model.afterLogin() // plan 68 §4.6: the result of the confirmation
                    }
                }) { Text("Log in") }
                OutlinedButton(onClick = { recovery = !recovery; code = "" }) {
                    Text(if (recovery) "Use a TOTP code" else "Use a recovery code")
                }
            }
        }
        if (model.loginResult.isNotEmpty()) NoticeText(model.loginResult, color = MaterialTheme.colorScheme.primary)
        if (model.renewing) Busy("Renewing the network access …")
        when {
            refused && session == null -> {
                Text("This network accepts no password and TOTP of Magrathea for a user of $idp: log in with $idp.")
            }
            refused -> {
                val until = DateFormat.getDateTimeInstance().format(Date(session!!.optString("expiresMs").toLongOrNull() ?: 0))
                Text("Logged in with $idp until $until.")
                OutlinedButton(enabled = !busy, onClick = { run { app.core.logout() } }) { Text("Log out") }
            }
            !w.optBoolean("hasCredentials") && roles == 0 && !access.short && !setupAnyway -> {
                // Plan 68 §5 (USE-03): a confirmation limit of 24 hours or shorter needs a login on this device.
                Text("You have no role in the network. You need a login for the admin functions, and when your " +
                    "network has a confirmation limit of 24 hours or shorter.")
                OutlinedButton(onClick = { setupAnyway = true }) { Text("Set up a login anyway") }
            }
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
                    Text("2. A new password and the code of the app:")
                    // ANDROID-08: two fields, as the web GUI: a typing error does not set a password that you do not
                    // know. The rule shows below the field, and the app checks it before the call.
                    val short = password.isNotEmpty() && password.encodeToByteArray().size < MIN_PASSWORD
                    OutlinedTextField(password, { password = it }, Modifier.fillMaxWidth(), label = { Text("New password") },
                        singleLine = true, visualTransformation = PasswordVisualTransformation(), isError = short,
                        supportingText = { Text("$MIN_PASSWORD characters or more") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                    val differ = password2.isNotEmpty() && password2 != password
                    OutlinedTextField(password2, { password2 = it }, Modifier.fillMaxWidth(),
                        label = { Text("The new password again") }, singleLine = true,
                        visualTransformation = PasswordVisualTransformation(), isError = differ,
                        supportingText = { Text(if (differ) "The two passwords are not the same." else "Type the same password again.") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                    CodeField(code) { code = it }
                    Button(enabled = !busy && !short && password.isNotEmpty() && password2 == password && code.isNotEmpty(), onClick = {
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
                loginForm()
            }
            else -> {
                if (again) {
                    Text("Log in again with your password and a TOTP code.")
                    loginForm()
                }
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
