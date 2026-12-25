package io.github.scm2342.magrathea

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.scm2342.magrathea.mobile.Mobile
import java.text.DateFormat
import java.util.Date

/**
 * The Settings tab: a list of the account, this device (the debug mode; "add a device" for a user without an admin
 * role), the client settings (plans/24) and the versions. Each row opens a screen.
 */
@Composable
fun SettingsTab(app: MagratheaApp, model: AppModel) {
    var sub by rememberSaveable { mutableStateOf("") }
    BackHandler(enabled = sub.isNotEmpty()) { sub = "" }
    val back = { sub = "" }
    when (sub) {
        "account" -> return AccountScreen(app, model, onChange = { model.refreshWho() }, onBack = back)
        "debug" -> return DebugScreen(app, model, back)
        "settings" -> return SettingsScreen(app, back)
        "add" -> return AdminScreen(app, model, addOnly = true, onBack = back)
        "forget" -> return ForgetScreen(app, model, back) // release 0.33 (plan 41 §2.2)
        "documents" -> return DocumentsScreen(app, back) // release 0.35 (plan 47)
        "licenses" -> return LicensesScreen(back)
    }
    val context = LocalContext.current
    val who = model.who
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        ScreenHeader("Settings")
        Group("Account")
        val account = when {
            who == null -> "The server nodes do not answer yet"
            else -> {
                val roles = model.roles.joinToString(", ").ifEmpty { "no role" }
                val until = who.optJSONObject("session")?.optString("expiresMs")?.toLongOrNull()
                "${who.optString("login")} · $roles · " +
                    if (until != null) "logged in until ${DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(until))}"
                    else "not logged in"
            }
        }
        NavRow(Icons.Person, "Account", account) { sub = "account" }
        NavRow(Icons.Info, "Documents", "The terms of use and the announcements of your network") { sub = "documents" }
        Group("This device")
        NavRow(Icons.Debug, "Debug mode", "The debug mode and the grants of this phone") { sub = "debug" }
        if (!model.admin) {
            NavRow(Icons.Add, "Add a device", "A single-use QR code for one new device of yours") { sub = "add" }
        }
        Group("Network")
        val custom = model.status?.optBoolean("customSettings") == true
        NavRow(Icons.Tune, "Client settings", if (custom) "Your changes are in use" else "The values of the network") {
            sub = "settings"
        }
        NavRow(Icons.Warning, "Forget network", "Leave the network: the device revokes itself, the app deletes its state") {
            sub = "forget"
        }
        if (model.who?.optJSONObject("session") != null && model.roles.any { it in WebGuiActivity.ROLES }) {
            Group("Advanced") // plan 46 §3.1
            WebGuiEntry(model, row = true)
        }
        Group("About")
        val version = runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }.getOrNull() ?: "?"
        StatusLine(Icons.Info, "Magrathea app $version, core ${Mobile.getVersion()}")
        NavRow(Icons.Info, "Licenses", "The licenses of the other software in this app") { sub = "licenses" }
    }
}

@Composable
private fun Group(title: String) {
    Text(title, Modifier.padding(top = 16.dp, bottom = 4.dp).semantics { heading() },
        style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
}
