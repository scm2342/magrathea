package io.github.scm2342.magrathea

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.ui.platform.LocalContext
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject

// The components of the app (the Android design, option A): the status card with the connection switch, the status
// texts, the peer rows with their path, the risk. A status is never only a color: each has an icon and a text.

/** The state of the connection, from the VpnService and the status of the core. */
enum class Conn(val text: String) {
    OFF("Not connected"),
    CONNECTING("Connecting"),
    CONNECTED("Connected"),
    DISCONNECTING("Disconnecting"),
}

fun connState(running: Boolean, status: JSONObject?): Conn = when {
    !running -> Conn.OFF
    status?.optBoolean("nebulaRunning") == true -> Conn.CONNECTED
    else -> Conn.CONNECTING
}

/**
 * The status card: the whole card is one switch for TalkBack ("VPN, connected") with a large switch. on is the
 * request of the user (the VpnService runs), the text is the state. busy: a start or a stop runs; the switch waits,
 * and the card shows a progress bar (ANDROID-03).
 */
@Composable
fun StatusCard(
    conn: Conn,
    title: String,
    detail: String,
    onToggle: (Boolean) -> Unit,
    enabled: Boolean = true,
    busy: Boolean = false,
    extra: @Composable () -> Unit = {},
) {
    val on = conn != Conn.OFF && conn != Conn.DISCONNECTING
    val colors = when (conn) {
        Conn.CONNECTED -> CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer)
        Conn.CONNECTING, Conn.DISCONNECTING -> CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.secondaryContainer,
            contentColor = MaterialTheme.colorScheme.onSecondaryContainer)
        Conn.OFF -> CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            contentColor = MaterialTheme.colorScheme.onSurface)
    }
    Card(Modifier.fillMaxWidth(), colors = colors, shape = MaterialTheme.shapes.extraLarge) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                Modifier.fillMaxWidth().heightIn(min = 64.dp)
                    .toggleable(value = on, enabled = enabled && !busy, role = Role.Switch, onValueChange = onToggle)
                    .semantics(mergeDescendants = true) {
                        contentDescription = "VPN"
                        // ANDROID-15: TalkBack tells a change of the state ("Connecting", "Connected").
                        liveRegion = LiveRegionMode.Polite
                        // A disabled switch: TalkBack tells why (the network does not permit a disconnect).
                        stateDescription = if (enabled || busy) conn.text else "${conn.text}, always on"
                    },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(conn.icon(), contentDescription = null, Modifier.size(32.dp))
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(title.uppercase(), style = MaterialTheme.typography.labelMedium)
                    Text(conn.text, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
                }
                // The large switch: 1.3 times the default size, in the touch area of the row.
                Switch(checked = on, onCheckedChange = null, enabled = enabled && !busy,
                    modifier = Modifier.padding(start = 12.dp, end = 8.dp).scale(1.3f))
            }
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (detail.isNotEmpty()) Text(detail, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
            extra()
        }
    }
}

fun Conn.icon(): ImageVector = when (this) {
    Conn.CONNECTED -> Icons.Connected
    Conn.CONNECTING, Conn.DISCONNECTING -> Icons.Sync
    Conn.OFF -> Icons.Off
}

/** An icon and a text: one TalkBack node with the text. */
@Composable
fun StatusLine(icon: ImageVector, text: String, tint: Color = LocalContentColor.current, modifier: Modifier = Modifier) {
    Row(modifier.semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, contentDescription = null, Modifier.size(18.dp), tint = tint)
        Spacer(Modifier.width(6.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium, color = tint)
    }
}

/** The path of a tunnel as a text with an icon: "direct", "via n1", or "no path yet". */
fun pathText(t: JSONObject): String = when (t.optString("path")) {
    "direct" -> "direct"
    "relay" -> "via " + t.list("relays").joinToString(", ").ifEmpty { "a relay" }
    else -> "no path yet"
}

@Composable
fun PathTag(t: JSONObject) {
    val (icon, tint) = when (t.optString("path")) {
        "direct" -> Icons.Direct to MaterialTheme.colorScheme.primary
        "relay" -> Icons.Relay to MaterialTheme.colorScheme.tertiary
        else -> Icons.Warning to LocalWarning.current.warning
    }
    Surface(shape = MaterialTheme.shapes.small, color = MaterialTheme.colorScheme.surfaceContainerHighest) {
        StatusLine(icon, pathText(t), tint, Modifier.padding(horizontal = 8.dp, vertical = 4.dp))
    }
}

/** A peer of this device (a tunnel of the status): one TalkBack node with the name, the addresses and the path. */
@Composable
fun PeerRow(t: JSONObject, note: String = "", onClick: (() -> Unit)? = null) {
    val name = t.optString("name")
    val overlay = t.list("overlayAddresses").joinToString(" ")
    val underlay = t.optString("underlayAddress")
    val label = listOf(name, note, overlay, pathText(t)).filter { it.isNotEmpty() }.joinToString(", ")
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp)
            .then(if (onClick != null) Modifier.clickable(onClickLabel = "Show the path", onClick = onClick) else Modifier)
            .clearAndSetSemantics { contentDescription = label }
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Surface(Modifier.size(40.dp), shape = MaterialTheme.shapes.extraLarge, color = MaterialTheme.colorScheme.secondaryContainer) {
            Row(horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
                Text(name.take(1).uppercase(), style = MaterialTheme.typography.titleMedium)
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(if (note.isEmpty()) name else "$name · $note", style = MaterialTheme.typography.titleSmall)
            Text(overlay, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            if (underlay.isNotEmpty()) {
                Text(underlay, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        PathTag(t)
    }
}

/** The risk class of a change: an icon and "Risk high"; high and critical in the error color, medium as a warning. */
@Composable
fun RiskTag(risk: String) {
    val tint = when (risk) {
        "high", "critical" -> MaterialTheme.colorScheme.error
        "medium" -> LocalWarning.current.warning
        else -> MaterialTheme.colorScheme.primary
    }
    StatusLine(if (risk == "low" || risk.isEmpty()) Icons.Info else Icons.Warning, "Risk ${risk.ifEmpty { "unknown" }}", tint)
}

/** A verification code or a fingerprint: large and monospace; TalkBack reads it character by character. */
@Composable
fun CodeText(label: String, code: String) {
    Column(Modifier.semantics(mergeDescendants = true) {
        contentDescription = "$label: " + code.filter { it.isLetterOrDigit() }.toList().joinToString(" ")
    }) {
        Text(label, style = MaterialTheme.typography.labelMedium)
        Text(code, fontFamily = FontFamily.Monospace, fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
    }
}

/** A section with a title (a heading for TalkBack) in a card. */
@Composable
fun SectionCard(title: String, icon: ImageVector? = null, content: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.semantics { heading() }, verticalAlignment = Alignment.CenterVertically) {
                icon?.let {
                    Icon(it, contentDescription = null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                }
                Text(title, style = MaterialTheme.typography.titleMedium)
            }
            content()
        }
    }
}

/** A hint in the warning container (the kill switch): an icon and a text, not the error color. */
@Composable
fun WarningCard(title: String, content: @Composable () -> Unit) {
    val w = LocalWarning.current
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = w.container, contentColor = w.onContainer)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.semantics(mergeDescendants = true) { heading() }, verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Warning, contentDescription = "Warning", Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(title, style = MaterialTheme.typography.titleMedium)
            }
            content()
        }
    }
}

/** An error: an icon and the text in the error color. TalkBack reads it when it shows or changes (ANDROID-15). */
@Composable
fun ErrorText(text: String) {
    Row(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }, verticalAlignment = Alignment.Top) {
        Icon(Icons.Warning, contentDescription = "Error", Modifier.size(18.dp), tint = MaterialTheme.colorScheme.error)
        Spacer(Modifier.width(6.dp))
        Text(text, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
    }
}

/**
 * A call that runs (ANDROID-06, plan 67 R2): a small progress indicator and a text ("Asking the server nodes …").
 * TalkBack reads the text when it shows.
 */
@Composable
fun Busy(text: String) {
    Row(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
        Spacer(Modifier.width(8.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}

/** The text of a call to the server nodes that runs. */
const val ASKING = "Asking the server nodes …"

/** The result of an action ("Accepted.", "Saved."): TalkBack reads it when it shows or changes (ANDROID-15). */
@Composable
fun NoticeText(
    text: String,
    style: TextStyle = MaterialTheme.typography.bodyMedium,
    color: Color = Color.Unspecified,
) {
    Text(text, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = style, color = color)
}

/**
 * A row of buttons or chips that wraps to a new line when the width is too small: large fonts, narrow screens
 * (ANDROID-16).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WrapRow(
    modifier: Modifier = Modifier,
    spacing: androidx.compose.ui.unit.Dp = 8.dp,
    content: @Composable () -> Unit,
) {
    FlowRow(modifier, horizontalArrangement = Arrangement.spacedBy(spacing), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        content()
    }
}

/** The text of a dialog that scrolls: with a large font, the buttons stay on the screen (ANDROID-16). */
@Composable
fun ScrollText(text: String) {
    Column(Modifier.verticalScroll(rememberScrollState())) { Text(text) }
}

/** A TOTP code: 6 digits, the number keyboard. */
@Composable
fun CodeField(code: String, onChange: (String) -> Unit) {
    OutlinedTextField(code, { v -> onChange(v.filter { it.isDigit() }.take(6)) }, Modifier.fillMaxWidth(),
        label = { Text("TOTP code") }, singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword))
}

/** A row that opens a screen: 56dp high, one TalkBack node. */
@Composable
fun NavRow(icon: ImageVector, title: String, subtitle: String = "", onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable(role = Role.Button, onClick = onClick)
            .semantics(mergeDescendants = true) {}.padding(horizontal = 4.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(16.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            if (subtitle.isNotEmpty()) {
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Icon(Icons.Chevron, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** The title of a screen; with onBack, a back button before it (TalkBack: "Back"). */
@Composable
fun ScreenHeader(title: String, onBack: (() -> Unit)? = null) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        onBack?.let {
            IconButton(onClick = it) { Icon(Icons.Back, contentDescription = "Back") }
            Spacer(Modifier.width(4.dp))
        }
        Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineSmall)
    }
}

@Composable
fun Section(title: String, content: @Composable () -> Unit) = SectionCard(title, null, content)

fun JSONObject.list(name: String): List<String> {
    val a = optJSONArray(name) ?: return emptyList()
    return List(a.length()) { a.getString(it) }
}

/**
 * FLAG_SECURE while the screen shows (question 337, plan 46): no screenshot, no screen recording, a blank image in the
 * recent apps. For the screens with secrets: the TOTP secret, the recovery codes, the QR code of a join token.
 */
@Composable
fun SecureScreen() {
    val activity = LocalContext.current as? android.app.Activity ?: return
    androidx.compose.runtime.DisposableEffect(activity) {
        activity.window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        onDispose { activity.window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE) }
    }
}

/**
 * The entry of the web GUI (plan 46 §3.1): the warning first, then the screen. Shown for a user with a session and a
 * role of the web GUI; a hint only: the server nodes check each call.
 */
@Composable
fun WebGuiEntry(model: AppModel, row: Boolean) {
    val who = model.who ?: return
    if (who.optJSONObject("session") == null || model.roles.none { it in WebGuiActivity.ROLES }) return
    val context = LocalContext.current
    var ask by remember { mutableStateOf(false) }
    if (row) {
        NavRow(Icons.Admin, "Open the web GUI", "All admin functions; made for a large screen") { ask = true }
    } else {
        androidx.compose.material3.TextButton(onClick = { ask = true }) { Text("More admin functions: the web GUI") }
    }
    if (ask) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { ask = false },
            title = { Text("The web GUI") },
            text = { ScrollText(WebGuiActivity.WARNING) },
            confirmButton = { androidx.compose.material3.TextButton(onClick = { ask = false; WebGuiActivity.open(context) }) { Text("Open") } },
            dismissButton = { androidx.compose.material3.TextButton(onClick = { ask = false }) { Text("Cancel") } },
        )
    }
}
