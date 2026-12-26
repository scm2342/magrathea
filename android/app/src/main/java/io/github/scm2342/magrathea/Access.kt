package io.github.scm2342.magrathea

import io.github.scm2342.magrathea.mobile.Mobile
import org.json.JSONObject
import java.text.DateFormat
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * The network access of this phone (plan 68 §4.5, ADR-0099) from Mobile.networkAccess: the state (information,
 * warning, ended; empty: nothing to show), a confirmation limit of 24 hours or shorter, the due time in milliseconds,
 * the text of the core and the action "Log in". The texts say "network access", never "session" (question 598).
 */
data class NetworkAccess(
    val state: String = "",
    val short: Boolean = false,
    val dueMs: Long = 0,
    val text: String = "",
    val login: Boolean = false,
) {
    /** The warning or the end: a card with a warning mark, and a notification. */
    val urgent: Boolean get() = state == WARNING || state == ENDED

    companion object {
        const val INFORMATION = "information"
        const val WARNING = "warning"
        const val ENDED = "ended"

        /** The network access for a status (the JSON of Status); the time in the text in the local time of the phone. */
        fun of(rawStatus: String): NetworkAccess {
            val j = runCatching { JSONObject(Mobile.networkAccess(rawStatus)) }.getOrNull() ?: return NetworkAccess()
            val a = NetworkAccess(
                state = j.optString("state"),
                short = j.optBoolean("short"),
                dueMs = j.optLong("dueMs"),
                text = j.optString("text"),
                login = j.optBoolean("login"),
            )
            return a.copy(text = localTimes(a.text, a.dueMs, System.currentTimeMillis(), TimeZone.getDefault(), Locale.getDefault()))
        }
    }
}

/**
 * USE-08 (plan 68 §5): the app formats the due time in the local time zone of the phone, in the format of the phone
 * (for example 5:30 PM). The core writes the time as "17:30" (today), "tomorrow 02:30" or "2027-01-08 17:30"
 * (devclient.AccessTime). This function puts the time of the phone in place of that text. When the text does not have
 * it (for example the core has another time zone), the text stays as it is.
 */
fun localTimes(text: String, dueMs: Long, now: Long, zone: TimeZone, locale: Locale): String {
    if (dueMs <= 0 || text.isEmpty()) return text
    val due = Date(dueMs)
    val cal = Calendar.getInstance(zone, locale).apply { timeInMillis = now }
    cal.set(Calendar.HOUR_OF_DAY, 0); cal.set(Calendar.MINUTE, 0); cal.set(Calendar.SECOND, 0); cal.set(Calendar.MILLISECOND, 0)
    val today = cal.timeInMillis
    cal.add(Calendar.DAY_OF_MONTH, 1)
    val tomorrow = cal.timeInMillis
    cal.add(Calendar.DAY_OF_MONTH, 1)
    val after = cal.timeInMillis
    fun fmt(f: DateFormat) = f.apply { timeZone = zone }.format(due)
    val goTime = fmt(SimpleDateFormat("HH:mm", Locale.ROOT))
    val (core, phone) = when (dueMs) {
        in today until tomorrow -> goTime to fmt(DateFormat.getTimeInstance(DateFormat.SHORT, locale))
        in tomorrow until after -> "tomorrow $goTime" to "tomorrow " + fmt(DateFormat.getTimeInstance(DateFormat.SHORT, locale))
        else -> fmt(SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.ROOT)) to
            fmt(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT, locale))
    }
    // Only the time of the network access: "until 17:30" and "ends at 17:30" (not the date of a long limit).
    return text.replace("until $core", "until $phone").replace("ends at $core", "ends at $phone")
}
