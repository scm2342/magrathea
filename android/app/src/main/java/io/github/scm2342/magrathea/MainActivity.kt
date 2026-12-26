package io.github.scm2342.magrathea

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private var shared by mutableStateOf("")
    private var sharedUri by mutableStateOf<Uri?>(null) // a join file from "open with": read off the UI thread (S-12)
    private val model: AppModel by viewModels()
    // A screen of the tab Settings from a notification (plan 68: "Log in" of the network access opens Account).
    private var openScreen by mutableStateOf("")

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        shared = sharedText(intent)
        openScreen = openTarget(intent?.getStringExtra(EXTRA_OPEN))
        val app = application as MagratheaApp
        // ANDROID-02 (plan 67 R6): the polls of the status and of the user only while the app is on the screen.
        lifecycleScope.launch { repeatOnLifecycle(Lifecycle.State.STARTED) { model.poll() } }
        setContent {
            LaunchedEffect(sharedUri) {
                sharedUri?.let { u ->
                    readJoinFile(contentResolver, u)
                        .onSuccess { shared = it }
                        .onFailure { Toast.makeText(this@MainActivity, it.message, Toast.LENGTH_LONG).show() }
                    sharedUri = null
                }
            }
            MagratheaTheme {
                // ANDROID-09: an invitation for a phone that has a network already: a message, not a silent drop.
                if (model.enrolled && shared.isNotBlank()) {
                    val name = model.status?.optString("networkName")?.ifEmpty { null }
                    AlertDialog(
                        onDismissRequest = { shared = "" },
                        title = { Text("This phone has a network") },
                        text = {
                            ScrollText("This phone is in the network ${name ?: "of its join"} already. A phone is in " +
                                "one network. To join another network, use \"Forget network\" first (the tab " +
                                "Settings), then open the invitation again.")
                        },
                        confirmButton = { TextButton(onClick = { shared = "" }) { Text("OK") } },
                    )
                }
                if (!model.enrolled) {
                    Surface(Modifier.fillMaxSize().safeDrawingPadding().imePadding()) {
                        JoinScreen(app, shared) { model.enrolled = true; model.refresh(); model.refreshWho() }
                    }
                } else {
                    MainScreen(app, model, openScreen) { openScreen = "" }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        sharedText(intent).takeIf { it.isNotEmpty() }?.let { shared = it }
        openTarget(intent.getStringExtra(EXTRA_OPEN)).takeIf { it.isNotEmpty() }?.let { openScreen = it }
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

    companion object {
        /** The extra of an intent with a screen of the tab Settings to open (for example "account"). */
        const val EXTRA_OPEN = "io.github.scm2342.magrathea.OPEN"

        /**
         * The screens that an intent can open (S-558): the activity is exported (the launcher, "share", "open with"),
         * so each app on the phone can send the extra. Only the screen of the notifications (Account); the launcher
         * sends no extra.
         */
        private val OPEN_SCREENS = setOf("account")

        /** The screen of the extra [EXTRA_OPEN] when it is in [OPEN_SCREENS]; else "" (the screen does not change). */
        fun openTarget(extra: String?): String = if (extra != null && extra in OPEN_SCREENS) extra else ""
    }
}

/** The tabs of the app (the Android design, option B). The Admin tab shows only for a user with an admin role. */
enum class Tab(val label: String, val icon: ImageVector) {
    HOME("Home", Icons.Home),
    NETWORK("Network", Icons.Network),
    ADMIN("Admin", Icons.Admin),
    SETTINGS("Settings", Icons.Settings),
}

@Composable
fun MainScreen(app: MagratheaApp, model: AppModel, open: String = "", opened: () -> Unit = {}) {
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    // The screen of the Settings tab ("" is the list): here, so that a card on Home can open a screen (ANDROID-17).
    var sub by rememberSaveable { mutableStateOf("") }
    val tabs = Tab.entries.filter { it != Tab.ADMIN || model.admin }
    // The roles can change (or the server nodes do not answer yet): then the Admin tab is not there.
    LaunchedEffect(tabs) { if (tab !in tabs) tab = Tab.HOME }
    LaunchedEffect(open) {
        if (open.isNotEmpty()) {
            tab = Tab.SETTINGS
            sub = open
            opened()
        }
    }
    Scaffold(
        bottomBar = {
            NavigationBar {
                tabs.forEach { t ->
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t; sub = "" },
                        // The label is the text of the item for TalkBack; the icon has no own description.
                        icon = { Icon(t.icon, contentDescription = null) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
            when (tab) {
                Tab.HOME -> HomeTab(app, model) { screen -> sub = screen; tab = Tab.SETTINGS }
                Tab.NETWORK -> NetworkTab(model)
                Tab.ADMIN -> AdminScreen(app, model = model)
                Tab.SETTINGS -> SettingsTab(app, model, sub) { sub = it }
            }
        }
    }
}
