package io.github.scm2342.magrathea

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import io.github.scm2342.magrathea.mobile.Mobile
import org.json.JSONObject

/**
 * The documents of the network (release 0.35, plan 47): the list of this phone and its user, the text of a document
 * (plain text in a Text: never HTML, no links), and the acceptance of the version that the screen showed.
 */
@Composable
fun DocumentsScreen(app: MagratheaApp, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    // ANDROID-06: null until the first answer (then "No documents." is true).
    var list by remember { mutableStateOf<List<JSONObject>?>(null) }
    var open by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var notice by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableStateOf(0) }
    var confirmWithdraw by remember { mutableStateOf(false) }
    var attachments by remember { mutableStateOf<List<JSONObject>>(emptyList()) }
    BackHandler(enabled = open != null) { open = null }
    fun run(op: () -> Unit) {
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { op() }
                error = null
            } catch (e: Exception) {
                error = e.message
            }
            busy = false
        }
    }
    LaunchedEffect(reload) {
        try {
            val j = withContext(Dispatchers.IO) { JSONObject(app.core.documents()) }
            val a = j.optJSONArray("documents")
            list = (0 until (a?.length() ?: 0)).map { a!!.getJSONObject(it) }
            error = null
        } catch (e: Exception) {
            error = e.message
        }
    }
    // Plan 60 §3.4, §5.1: the attachments after the check of the agent of the core; the fields and the fixed text,
    // no save (Android does not apply the limits of a CA certificate in the store of the user).
    LaunchedEffect(open) {
        val d = open
        attachments = emptyList()
        if (d != null && (d.optJSONArray("attachments")?.length() ?: 0) > 0) {
            try {
                val j = withContext(Dispatchers.IO) { JSONObject(app.core.checkAttachments(d.optString("id"))) }
                val a = j.optJSONArray("attachments")
                attachments = (0 until (a?.length() ?: 0)).map { a!!.getJSONObject(it) }
            } catch (e: Exception) {
                error = e.message
            }
        }
    }
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        val doc = open
        ScreenHeader(doc?.optString("title") ?: "Documents", if (doc != null) ({ open = null }) else onBack)
        error?.let { ErrorText(it) }
        if (busy) Busy(ASKING)
        notice?.let { NoticeText(it) }
        if (doc != null) {
            // The hash of the shown version goes with the acceptance: a later version is not accepted by mistake.
            val hashHex = android.util.Base64.decode(doc.optString("hash"), android.util.Base64.DEFAULT)
                .joinToString("") { "%02x".format(it) }
            Text("${Mobile.label("document", doc.optString("type"))}, version ${doc.optLong("version")}", style = MaterialTheme.typography.bodySmall)
            Card(Modifier.fillMaxWidth()) {
                Text(doc.optString("text"), Modifier.padding(12.dp))
            }
            attachments.forEachIndexed { i, a -> AttachmentCard(i + 1, a) }
            val accepted = list.orEmpty().any { it.optString("documentId") == doc.optString("id") && it.optLong("acceptedMs") > 0 }
            if (accepted) {
                val required = doc.optBoolean("required")
                // The effect of a withdrawal shows before the button.
                val effect = if (required) "If you withdraw it, your devices are restricted until you accept it again."
                else "You can accept it again later."
                Text("You accepted this version.")
                if (required) StatusLine(Icons.Warning, effect)
                OutlinedButton(enabled = !busy, onClick = { confirmWithdraw = true }) { Text("Withdraw my acceptance") }
                if (confirmWithdraw) {
                    AlertDialog(
                        onDismissRequest = { confirmWithdraw = false },
                        title = { Text("Withdraw \"${doc.optString("title")}\"?") },
                        text = { ScrollText(effect) },
                        confirmButton = {
                            TextButton(onClick = {
                                confirmWithdraw = false
                                run {
                                    app.core.withdrawDocument(doc.optString("id"))
                                    notice = if (required) "Withdrawn. Your devices are restricted until you accept " +
                                        "it again." else "Withdrawn."
                                    open = null
                                    reload++
                                }
                            }) { Text("Withdraw") }
                        },
                        dismissButton = { TextButton(onClick = { confirmWithdraw = false }) { Text("Cancel") } },
                    )
                }
            } else if (doc.optString("kind") == "grant" || doc.optString("type") == "debug-grant") {
                // Plan 65 §6, S-495: the phone accepts a grant (the debug grant, the reporting grant), with the lock of
                // the phone; the user path does not.
                Text("Accept it for this phone: the tab Settings, Debug mode, Grants of this phone.")
            } else {
                Button(enabled = !busy, onClick = {
                    run {
                        app.core.acceptDocument(doc.optString("id"), hashHex)
                        notice = "Accepted."
                        open = null
                        reload++
                    }
                }) { Text("I accept this version") }
                Text("The phone signs the acceptance with its key. The server nodes record the version and the time.",
                    style = MaterialTheme.typography.bodySmall)
            }
            return@Column
        }
        val docs = list
        if (docs == null) {
            if (error == null) Busy(ASKING)
            return@Column
        }
        if (docs.isEmpty()) Text("No documents.")
        docs.forEach { d ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(d.optString("title"))
                    Text(state(d), style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(enabled = !busy, onClick = {
                        run {
                            val j = JSONObject(app.core.document(d.optString("documentId")))
                            open = j
                        }
                    }) { Text("Read") }
                }
            }
        }
    }
}

private fun state(d: JSONObject): String {
    val fmt = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
    val accepted = d.optString("acceptedMs").toLongOrNull() ?: 0
    val deadline = d.optString("deadlineMs").toLongOrNull() ?: 0
    return when {
        accepted > 0 -> "Accepted ${fmt.format(Date(accepted))}"
        d.optBoolean("restricted") -> "Your devices are restricted: accept it"
        deadline > 0 && deadline < System.currentTimeMillis() -> "Accept it now"
        deadline > 0 -> "Accept it before ${fmt.format(Date(deadline))}"
        else -> "Not accepted (optional)"
    }
}

/** An attachment after the check of the agent (plan 60 §5): the fields, the fingerprint in full, the fixed texts. */
@Composable
private fun AttachmentCard(n: Int, a: JSONObject) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (a.has("error")) {
                Text("Attachment $n")
                ErrorText(a.optString("error"))
                return@Column
            }
            val kind = if (a.optBoolean("selfSigned")) "root CA" else "intermediate CA"
            Text("Attachment $n: ${a.optString("label")} (${a.optString("type")}, $kind)")
            val fmt = DateFormat.getDateInstance(DateFormat.SHORT)
            val names = a.optJSONArray("permittedNames")
            val addrs = a.optJSONArray("permittedAddresses")
            fun list(j: org.json.JSONArray?) = (0 until (j?.length() ?: 0)).joinToString(", ") { j!!.getString(it) }
            Text("Subject: ${a.optString("subject")}", style = MaterialTheme.typography.bodySmall)
            Text("SHA-256: ${a.optString("fingerprint")}", style = MaterialTheme.typography.bodySmall)
            Text("Valid: ${fmt.format(Date(a.optString("notBeforeMs").toLongOrNull() ?: 0))} to " +
                fmt.format(Date(a.optString("notAfterMs").toLongOrNull() ?: 0)), style = MaterialTheme.typography.bodySmall)
            Text("Web sites: ${list(names)}", style = MaterialTheme.typography.bodySmall)
            Text("Addresses: ${list(addrs).ifEmpty { "none" }}", style = MaterialTheme.typography.bodySmall)
            Text(a.optString("notice"))
            if (!a.optBoolean("savePermitted")) Text(a.optString("saveRefusal"))
        }
    }
}
