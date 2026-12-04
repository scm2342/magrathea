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
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector

class MainActivity : ComponentActivity() {
    private var shared by mutableStateOf("")
    private var sharedUri by mutableStateOf<Uri?>(null) // a join file from "open with": read off the UI thread (S-12)
    private val model: AppModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        shared = sharedText(intent)
        val app = application as MagratheaApp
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
                if (!model.enrolled) {
                    Surface(Modifier.fillMaxSize().safeDrawingPadding().imePadding()) {
                        JoinScreen(app, shared) { model.enrolled = true; model.refresh(); model.refreshWho() }
                    }
                } else {
                    MainScreen(app, model)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        sharedText(intent).takeIf { it.isNotEmpty() }?.let { shared = it }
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
}

/** The tabs of the app (the Android design, option B). The Admin tab shows only for a user with an admin role. */
enum class Tab(val label: String, val icon: ImageVector) {
    HOME("Home", Icons.Home),
    NETWORK("Network", Icons.Network),
    ADMIN("Admin", Icons.Admin),
    SETTINGS("Settings", Icons.Settings),
}

@Composable
fun MainScreen(app: MagratheaApp, model: AppModel) {
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    val tabs = Tab.entries.filter { it != Tab.ADMIN || model.admin }
    // The roles can change (or the server nodes do not answer yet): then the Admin tab is not there.
    LaunchedEffect(tabs) { if (tab !in tabs) tab = Tab.HOME }
    Scaffold(
        bottomBar = {
            NavigationBar {
                tabs.forEach { t ->
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t },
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
                Tab.HOME -> HomeTab(app, model)
                Tab.NETWORK -> NetworkTab(model)
                Tab.ADMIN -> AdminScreen(app, model = model)
                Tab.SETTINGS -> SettingsTab(app, model)
            }
        }
    }
}
