package io.github.scm2342.magrathea

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent

/**
 * Opens a login page of an IdP in a Custom Tab (question 352): the browser of the user with its session at the IdP,
 * not the WebView of the app, which many IdPs refuse. Without such a browser: the default browser. False: no browser.
 */
fun openLoginPage(context: Context, url: String): Boolean {
    val uri = Uri.parse(url)
    return try {
        CustomTabsIntent.Builder().build().launchUrl(context, uri)
        true
    } catch (e: ActivityNotFoundException) {
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, uri))
            true
        } catch (e: ActivityNotFoundException) {
            false
        }
    }
}
