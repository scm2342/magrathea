package io.github.scm2342.magrathea

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.scm2342.magrathea.mobile.Mobile

/**
 * The licenses of the other software in the app: the Android libraries (the asset that the Gradle task
 * androidLicenses writes at build time) and the Go core (the Go standard library and the Go modules). Their licenses
 * require the notices with the app.
 */
@Composable
fun LicensesScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val parts = remember {
        val android = runCatching {
            context.assets.open(ANDROID_LICENSES).bufferedReader().use { it.readText() }
        }.getOrDefault("The list of the Android libraries is missing in this build.")
        (android + "\n\n" + Mobile.licenses()).split("\n\n")
    }
    LazyColumn(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { ScreenHeader("Licenses", onBack) }
        items(parts) { p ->
            Text(p, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        }
    }
}

/** The asset of the Gradle task androidLicenses (app/build.gradle.kts). */
const val ANDROID_LICENSES = "licenses-android.txt"
