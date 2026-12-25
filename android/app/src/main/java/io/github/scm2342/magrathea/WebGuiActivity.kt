package io.github.scm2342.magrathea

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import io.github.scm2342.magrathea.mobile.WebGUIListener
import java.io.ByteArrayInputStream
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The web GUI in the app (plan 46, ADR-0076): the pages of internal/gui in a WebView. The link comes from the core in
 * this process (OpenWebGUI), never from an intent; the activity is not exported. The gate lets a request through
 * only while the GUI runs and only to the base of this start; FLAG_SECURE keeps the screen out of screenshots.
 */
class WebGuiActivity : ComponentActivity() {
    private lateinit var app: MagratheaApp
    private lateinit var frame: FrameLayout
    private var web: WebView? = null
    private val open = AtomicBoolean(false) // the gate: Stopping clears it before the listener of the GUI closes
    @Volatile private var allowed = "" // http://127.0.0.1:<port>/s/<base>/
    @Volatile private var link = "" // the link of the GUI of this screen (S-128: close only this GUI)
    private var pending: ByteArray? = null // a download that waits for the file picker
    private val ui = Handler(Looper.getMainLooper())
    private val background = Runnable { app.core.closeWebGUIOf(link) } // 5 minutes in the background (plan 46 §3.5)

    private val savePicker = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val data = pending
        pending = null
        if (uri != null && data != null) {
            runCatching { contentResolver.openOutputStream(uri)?.use { it.write(data) } }
        }
    }

    private val listener = object : WebGUIListener {
        override fun stopping() {
            open.set(false)
            ui.post { showStopped() }
        }

        override fun save(name: String, mime: String, data: ByteArray) {
            ui.post {
                pending = data
                runCatching { savePicker.launch(name) }.onFailure { pending = null }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // Edge-to-edge on each version (as MainActivity; enforced from targetSdk 35): the insets below are the same
        // on all phones, and the emulator test (Android 13) checks them.
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        app = application as MagratheaApp
        frame = FrameLayout(this)
        // The windows are edge-to-edge from targetSdk 35: without the insets, the page goes behind the status bar and
        // the camera cutout (the test on a phone). The frame keeps the WebView inside the system bars, the cutout and
        // the keyboard.
        frame.setOnApplyWindowInsetsListener { v, insets ->
            val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
            v.setPadding(i.left, i.top, i.right, i.bottom)
            WindowInsets.CONSUMED
        }
        setContentView(frame)
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val w = web
                if (w != null && open.get() && w.canGoBack()) w.goBack() else finish()
            }
        })
        start()
    }

    /** Starts the GUI in the core and loads its link (a new start after a stop: a new link). */
    private fun start() {
        showText("Starting the web GUI …", null)
        Thread {
            val link = runCatching { app.core.openWebGUI(listener) }
            ui.post {
                if (isFinishing || isDestroyed) return@post
                link.onSuccess { load(it) }.onFailure { showText("The web GUI did not start: ${it.message}", "Try again") }
            }
        }.start()
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun load(link: String) {
        this.link = link
        val u = Uri.parse(link)
        allowed = "http://127.0.0.1:${u.port}${u.path}"
        clearWebData()
        val w = WebView(this)
        w.settings.apply {
            javaScriptEnabled = true // gui.js: the secret into the cookie, the updates, the forms
            domStorageEnabled = true // gui.js keeps the values of a form in sessionStorage
            allowFileAccess = false
            allowContentAccess = false
            setSupportMultipleWindows(false)
            setGeolocationEnabled(false)
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        }
        WebView.setWebContentsDebuggingEnabled(applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0)
        w.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                val url = request.url.toString()
                if (open.get() && url.startsWith(allowed)) return null
                // The gate (ADR-0076): no request to a port that the GUI does not hold.
                return WebResourceResponse("text/plain", "utf-8", 403, "Forbidden", emptyMap(), ByteArrayInputStream(ByteArray(0)))
            }

            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val url = request.url
                if (open.get() && url.toString().startsWith(allowed)) return false
                if (url.scheme == "https") {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, url))
                    } catch (_: ActivityNotFoundException) {
                    }
                }
                return true
            }
        }
        w.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(view: WebView, callback: ValueCallback<Array<Uri>>, params: FileChooserParams): Boolean = false
        }
        frame.removeAllViews()
        frame.addView(w, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        web?.destroy()
        web = w
        open.set(true)
        w.loadUrl(link)
    }

    private fun showStopped() {
        if (isFinishing || isDestroyed) return
        clearWebData()
        showText("The web GUI stopped.", "Open again")
    }

    private fun showText(text: String, button: String?) {
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
        }
        col.addView(TextView(this).apply { this.text = text; textSize = 18f })
        if (button != null) col.addView(Button(this).apply { this.text = button; setOnClickListener { start() } })
        frame.removeAllViews()
        web?.destroy()
        web = null
        frame.addView(col, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
    }

    /** The cookies, the cache and the web storage of the WebView (plan 46 §3.4). */
    private fun clearWebData() {
        CookieManager.getInstance().removeAllCookies(null)
        WebStorage.getInstance().deleteAllData()
        web?.clearCache(true)
    }

    override fun onStart() {
        super.onStart()
        ui.removeCallbacks(background)
    }

    override fun onStop() {
        super.onStop()
        if (!isFinishing) ui.postDelayed(background, 5 * 60 * 1000L)
    }

    override fun onDestroy() {
        ui.removeCallbacks(background)
        open.set(false)
        app.core.closeWebGUIOf(link) // S-128: a late onDestroy does not stop the GUI of a new screen
        clearWebData()
        web?.destroy()
        web = null
        super.onDestroy()
    }

    companion object {
        /** The roles that the web GUI uses (plan 46 §3.1); a hint only: the server nodes check each call. */
        val ROLES = setOf("owner", "admin", "approver", "viewer", "debugger")

        const val WARNING = "The web GUI has all admin functions of the network. It is made for a large screen. Each " +
            "change shows the review of the server nodes, as in the app. Passkeys and the login with an identity provider are not available here."

        fun open(context: Context) = context.startActivity(Intent(context, WebGuiActivity::class.java))
    }
}
