package io.github.scm2342.magrathea

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import java.io.File
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * The local diagnostic capture (plan 75, ADR-0103): the user records the logs of the app, the agent and Nebula at the
 * level debug, the network events of Android, the DNS queries with their names, the tunnels and snapshots into a file
 * on this phone. Nothing goes to the server nodes. The share needs a question and the lock of the phone.
 */
@Composable
fun CaptureSection(app: MagratheaApp) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var st by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var minutes by remember { mutableStateOf(30) }
    var ask by remember { mutableStateOf(false) }
    var refresh by remember { mutableStateOf(0) }
    val lifecycle = (LocalContext.current as LifecycleOwner).lifecycle
    LaunchedEffect(refresh) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                try {
                    st = JSONObject(withContext(Dispatchers.IO) { app.core.captureStatus() })
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    error = e.message
                }
                delay(5_000L)
            }
        }
    }
    fun run(f: () -> Unit) = scope.launch {
        try {
            withContext(Dispatchers.IO) { f() }
            error = null
        } catch (x: Exception) {
            error = x.message
        }
        refresh++
    }
    Section("Local diagnostic capture") {
        Text("Records much data of this phone into a file on this phone, for a problem that you can not see " +
            "otherwise: the logs at the level debug, the network events of Android, the DNS queries with the names, " +
            "the tunnels. Nothing goes to the server nodes. You give the file to a person who helps you.",
            style = MaterialTheme.typography.bodySmall)
        val s = st
        val fmt = DateFormat.getDateTimeInstance()
        when {
            s == null -> Busy("Reading the capture …")
            s.optBoolean("running") -> {
                val until = s.optString("untilMs").toLongOrNull() ?: 0L
                Text("Runs until ${fmt.format(Date(until))} (${sizeText(s)}).")
                Button(onClick = { run { app.core.stopCapture() } }) { Text("Stop") }
            }
            else -> {
                val locked = s.optBoolean("locked")
                if (!s.optBoolean("allowed")) {
                    Text(if (locked) "Your admin does not permit a capture on this phone." else
                        "The client setting debug.capture is deny on this phone.")
                } else {
                    listOf(30, 120, 1440).forEach { m ->
                        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(selected = minutes == m,
                            role = Role.RadioButton, onClick = { minutes = m }), verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = minutes == m, onClick = null)
                            Text(when (m) { 30 -> "For 30 minutes"; 120 -> "For 2 hours"; else -> "For 24 hours" },
                                Modifier.padding(start = 8.dp))
                        }
                    }
                    Text("Most data comes while the VPN is on. A new capture replaces the old file.",
                        style = MaterialTheme.typography.bodySmall)
                    Button(onClick = {
                        run {
                            deleteShareCopy(context, CAPTURE_DIR) // S-653: a new capture replaces the old file
                            app.core.startCapture(minutes * 60_000L)
                        }
                    }) { Text("Start") }
                }
                if (s.optBoolean("file")) {
                    val end = s.optString("endMs").toLongOrNull() ?: 0L
                    Text("The last capture ended ${fmt.format(Date(end))}: ${s.optString("reason")} (${sizeText(s)}).",
                        style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { ask = true }) { Text("Share the capture") }
                    OutlinedButton(onClick = {
                        run {
                            app.core.deleteCapture()
                            deleteShareCopy(context, CAPTURE_DIR) // S-653: also the copy of the last share
                        }
                    }) { Text("Delete the capture") }
                }
            }
        }
        s?.optString("error")?.takeIf { it.isNotEmpty() }?.let { ErrorText("The capture stopped: $it") }
        error?.let { ErrorText(it) }
    }
    if (ask) {
        AlertDialog(
            onDismissRequest = { ask = false },
            title = { Text("Share the capture?") },
            text = { Text(CAPTURE_WARNING) },
            confirmButton = {
                TextButton(onClick = {
                    ask = false
                    unlock(context, "Capture", "Unlock to share the capture", {
                        scope.launch {
                            try {
                                val file = withContext(Dispatchers.IO) { exportCapture(context, app) }
                                shareCapture(context, file)
                                error = null
                            } catch (x: Exception) {
                                error = x.message
                            }
                        }
                    }, { error = it })
                }) { Text("Share") }
            },
            dismissButton = { TextButton(onClick = { ask = false }) { Text("Cancel") } },
        )
    }
}

/** The text of the question before the share of a capture. */
const val CAPTURE_WARNING = "The file has much data of this phone: the names that you looked up, the addresses of " +
    "the devices of your network and of the local network, the Wi-Fi and mobile networks, and the logs at the level " +
    "debug. It has no keys and no traffic. Share it only with a person whom you trust."

private fun sizeText(s: JSONObject): String {
    val b = s.optString("size").toLongOrNull() ?: 0L
    return if (b >= 1 shl 20) "%.1f MiB".format(b / 1048576.0) else "%d KiB".format(b / 1024)
}

/** The folder of the provider for the shared capture (file_paths.xml). */
private const val CAPTURE_DIR = "capture"

/** Deletes the copy of the last share in the folder dir of the cache (S-653). */
fun deleteShareCopy(context: Context, dir: String) {
    File(context.cacheDir, dir).listFiles()?.forEach { it.delete() }
}

/**
 * Deletes the copies of the last shares of the capture and of the logs (S-653: "Forget network"). An app that got a
 * file through the share sheet keeps its own copy.
 */
fun deleteShareCopies(context: Context) {
    deleteShareCopy(context, CAPTURE_DIR)
    deleteShareCopy(context, "logs")
}

/** Exports the capture into the folder of the provider (one file; a new share replaces it). */
private fun exportCapture(context: Context, app: MagratheaApp): File {
    val dir = File(context.cacheDir, CAPTURE_DIR).apply { mkdirs() }
    val file = File(dir, "magrathea-capture.jsonl.gz")
    file.delete()
    app.core.exportCapture(file.path)
    return file
}

/** Opens the share sheet for the capture file, without this app. */
private fun shareCapture(context: Context, file: File) {
    val uri = FileProvider.getUriForFile(context, context.packageName + ".logs", file)
    val send = Intent(Intent.ACTION_SEND).apply {
        type = "application/gzip"
        putExtra(Intent.EXTRA_STREAM, uri)
        putExtra(Intent.EXTRA_SUBJECT, "Magrathea diagnostic capture")
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    val chooser = Intent.createChooser(send, "Share the capture").apply {
        putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(ComponentName(context, MainActivity::class.java)))
    }
    context.startActivity(chooser)
}
