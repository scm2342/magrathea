package io.github.scm2342.magrathea

import android.content.ContentResolver
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.io.InputStream

/** The largest join file: the same limit as the CLI (S-12, release 0.25.2). */
const val MAX_JOIN_FILE = 64 * 1024

/** Reads a join file on the IO dispatcher, not on the UI thread: at most MAX_JOIN_FILE bytes (S-12). */
suspend fun readJoinFile(resolver: ContentResolver, uri: Uri): Result<String> = withContext(Dispatchers.IO) {
    runCatching {
        val s = resolver.openInputStream(uri) ?: throw IOException("the file can not be opened")
        s.use { limitedText(it, MAX_JOIN_FILE) }
    }
}

/** Reads at most max bytes as text; a longer stream is an error. */
fun limitedText(s: InputStream, max: Int): String {
    val buf = ByteArray(max + 1)
    var n = 0
    while (n < buf.size) {
        val r = s.read(buf, n, buf.size - n)
        if (r < 0) break
        n += r
    }
    if (n > max) throw IOException("the join file is larger than ${max / 1024} KiB")
    return buf.decodeToString(0, n).trim()
}
