package io.github.scm2342.magrathea

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.FileProvider
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * "Share the logs" (question 535): the newest log lines of the core, the agent and Nebula as a file, through the
 * share sheet of Android, after a question to the user. The file is in the cache of the app; only the app that the
 * user selects gets a grant to read it.
 */
@Composable
fun ShareLogsSection(app: MagratheaApp) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var ask by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    Section("Logs") {
        Text("The newest log lines of this phone, for a person who helps you. A debugger gets them with the scope " +
            "logs; this button gives them as a file to an app that you select.", style = MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick = { ask = true }) { Text("Share the logs") }
        error?.let { ErrorText(it) }
    }
    if (ask) {
        AlertDialog(
            onDismissRequest = { ask = false },
            title = { Text("Share the logs?") },
            text = { Text(SHARE_WARNING) },
            confirmButton = {
                TextButton(onClick = {
                    ask = false
                    scope.launch {
                        try {
                            val file = withContext(Dispatchers.IO) { writeLogs(context, app.core.logs()) }
                            shareLogs(context, file)
                            error = null
                        } catch (x: Exception) {
                            error = x.message
                        }
                    }
                }) { Text("Share") }
            },
            dismissButton = { TextButton(onClick = { ask = false }) { Text("Cancel") } },
        )
    }
}

/** The text of the question before the share. */
const val SHARE_WARNING = "The file has the log lines of this phone: the addresses and the names of devices of your " +
    "network, the addresses of the local network and the errors. It has no keys and no names that you looked up. " +
    "Share it only with a person whom you trust."

/** Writes the text into the folder of the provider (one file; a new share replaces it). */
fun writeLogs(context: Context, text: String): File {
    val dir = File(context.cacheDir, "logs").apply { mkdirs() }
    val file = File(dir, "magrathea-log.txt")
    file.writeText(text)
    return file
}

/** Opens the share sheet for the file, without this app (its filter takes a join text). */
fun shareLogs(context: Context, file: File) {
    val uri = FileProvider.getUriForFile(context, context.packageName + ".logs", file)
    val send = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_STREAM, uri)
        putExtra(Intent.EXTRA_SUBJECT, "Magrathea log")
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    val chooser = Intent.createChooser(send, "Share the logs").apply {
        putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(ComponentName(context, MainActivity::class.java)))
    }
    context.startActivity(chooser)
}
