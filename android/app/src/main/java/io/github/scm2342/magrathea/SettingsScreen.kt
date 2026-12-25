package io.github.scm2342.magrathea

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import io.github.scm2342.magrathea.mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener

/**
 * The client settings (plans/24): the effective values, the overrides of the user, the advanced mode. The rule of
 * your admin decides which settings the user can change (simple; advanced only in the advanced mode;
 * locked never).
 */
@Composable
fun SettingsScreen(app: MagratheaApp, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var settings by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var confirm by remember { mutableStateOf(false) }
    var confirmReset by remember { mutableStateOf(false) }
    // ANDROID-13: the result of "Save" and "Reset" shows in the card of the setting (key to the text), not at the top.
    var saved by remember { mutableStateOf<Pair<String, String>?>(null) }
    var failed by remember { mutableStateOf<Pair<String, String>?>(null) }
    fun run(key: String = "", done: String = "", op: () -> String) {
        scope.launch {
            try {
                settings = JSONObject(withContext(Dispatchers.IO) { op() })
                error = null
                failed = null
                saved = if (key.isEmpty()) null else key to done
            } catch (e: Exception) {
                saved = null
                if (key.isEmpty()) {
                    error = e.message
                } else {
                    failed = key to (e.message ?: "The change failed.")
                }
            }
        }
    }
    LaunchedEffect(Unit) { run { app.core.settings() } }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text("Advanced mode") },
            text = { ScrollText("The advanced settings can break the connection of this device. Change them only " +
                "when your admin tells you to.") },
            confirmButton = { TextButton(onClick = { confirm = false; run { app.core.setAdvanced(true, true) } }) { Text("Turn on") } },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } },
        )
    }
    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Remove all my changes") },
            text = { ScrollText("Each setting that you changed gets the value of your admin (or the default) again. " +
                "The advanced mode does not change.") },
            confirmButton = {
                TextButton(onClick = { confirmReset = false; run { app.core.setOverride("", "", true) } }) { Text("Remove") }
            },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Cancel") } },
        )
    }
    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ScreenHeader("Client settings", onBack)
        error?.let { ErrorText(it) }
        val s = settings
        if (s == null) {
            if (error == null) Busy("Reading the settings …") // ANDROID-06
            return@Column
        }
        val advanced = s.optBoolean("advanced")
        // The whole row is one switch (48dp or more; TalkBack: "Advanced mode, switch").
        Row(
            Modifier.fillMaxWidth().heightIn(min = 56.dp).toggleable(value = advanced, role = Role.Switch,
                onValueChange = { on -> if (on) confirm = true else run { app.core.setAdvanced(false, false) } }),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text("Advanced mode")
                Text("More settings. They can break the connection.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = advanced, onCheckedChange = null)
        }
        val list = s.optJSONArray("settings") ?: JSONArray()
        for (i in 0 until list.length()) {
            val st = list.getJSONObject(i)
            val key = st.optString("key")
            val savedText = saved?.takeIf { it.first == key }?.second
            val failedText = failed?.takeIf { it.first == key }?.second
            SettingCard(st, advanced, savedText, failedText) { value ->
                run(key, if (value.isEmpty()) "Reset." else "Saved.") { app.core.setOverride(key, value, false) }
            }
        }
        // ANDROID-13: only with a change, and after a confirmation.
        if ((0 until list.length()).any { list.getJSONObject(it).optString("override").isNotEmpty() }) {
            OutlinedButton(onClick = { confirmReset = true }) { Text("Remove all my changes …") }
        }
    }
}

@Composable
private fun SettingCard(st: JSONObject, advanced: Boolean, saved: String?, failed: String?, set: (String) -> Unit) {
    val key = st.optString("key")
    val rule = st.optString("rule")
    val value = st.optString("value")
    val editable = rule == "simple" || (rule == "advanced" && advanced)
    // ANDROID-13: the edited text survives a rotation (not a secret).
    var text by rememberSaveable(st.toString()) { mutableStateOf(display(st.optString("override").ifEmpty { value })) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(key, style = MaterialTheme.typography.titleSmall, fontFamily = FontFamily.Monospace)
            Text(st.optString("doc"), style = MaterialTheme.typography.bodySmall)
            Text("Value: ${display(value)} (from ${st.optString("source")}; ${Mobile.label("rule", rule)})")
            if (st.optString("override").isNotEmpty() && !st.optBoolean("applies")) {
                Text("Your change does not apply: the rule of your admin does not permit it.",
                    color = MaterialTheme.colorScheme.error)
            }
            if (editable) {
                val choices = st.optJSONArray("choices")?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
                if (choices.isEmpty()) {
                    OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text(key) }, singleLine = true,
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
                } else {
                    // A setting with a fixed set of values: a choice, not a text field (no typing errors).
                    ChoiceField(key, text, choices) { text = it }
                }
                WrapRow {
                    OutlinedButton(onClick = { set(encode(text, value)) }) { Text("Save") }
                    if (st.optString("override").isNotEmpty()) {
                        OutlinedButton(onClick = { set("") }) { Text("Reset") }
                    }
                }
                failed?.let { ErrorText(it) }
                saved?.let { NoticeText(it, color = MaterialTheme.colorScheme.primary) }
            }
        }
    }
}

/** The value of a setting with a fixed set of values: a button that opens the list of the values. */
@Composable
private fun ChoiceField(key: String, selected: String, choices: List<String>, select: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(onClick = { open = true }, Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(selected, Modifier.weight(1f))
            Spacer(Modifier.width(8.dp))
            Icon(Icons.Chevron, contentDescription = "Choose the value of $key", Modifier.rotate(90f))
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            for (c in choices) {
                DropdownMenuItem(text = { Text(c) }, onClick = { select(c); open = false })
            }
        }
    }
}

/** A JSON value for the user: a string without quotes, a list with commas. */
fun display(json: String): String = when (val v = runCatching { JSONTokener(json).nextValue() }.getOrNull()) {
    is String -> v
    is JSONArray -> List(v.length()) { v.get(it).toString() }.joinToString(", ")
    null -> json
    else -> v.toString()
}

/** The input of the user as JSON of the same type as the current value. */
fun encode(input: String, like: String): String = when (runCatching { JSONTokener(like).nextValue() }.getOrNull()) {
    is String -> JSONObject.quote(input.trim())
    is JSONArray -> JSONArray(input.split(",").map { it.trim() }.filter { it.isNotEmpty() }).toString()
    else -> input.trim()
}
