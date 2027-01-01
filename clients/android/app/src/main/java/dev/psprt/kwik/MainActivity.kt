package dev.psprt.kwik

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Log
import android.view.ViewGroup
import android.webkit.ConsoleMessage
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import libkwik.Libkwik
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import java.util.concurrent.TimeUnit

class MainActivity : AppCompatActivity() {
    private lateinit var webView: WebView
    private var pendingConfig: String = KwikVpnService.DEFAULT_CONFIG
    private var pendingBypassLan: Boolean = true
    private var safeTopPx: Int = 0
    private var safeBottomPx: Int = 0

    private val prefs by lazy { getSharedPreferences("kwik_mobile", Context.MODE_PRIVATE) }
    private val profilesDir by lazy { File(filesDir, "profiles").apply { mkdirs() } }

    private val vpnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            launchVpnService(pendingConfig, pendingBypassLan)
        } else {
            notifyJsVpnState("STOPPED", "VPN permission denied")
        }
    }

    private val notifLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Continue regardless of notification permission result
    }

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        Thread {
            try {
                var displayName = "config.jsonc"
                contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    if (c.moveToFirst()) {
                        val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) {
                            val n = c.getString(idx)
                            if (!n.isNullOrBlank()) displayName = n
                        }
                    }
                }
                val maxBytes = 2 * 1024 * 1024
                val bytes = contentResolver.openInputStream(uri)?.use { ins ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(8192)
                    var total = 0
                    while (true) {
                        val r = ins.read(buf)
                        if (r <= 0) break
                        total += r
                        if (total > maxBytes) throw IllegalStateException("File too large (>2 MB)")
                        out.write(buf, 0, r)
                    }
                    out.toByteArray()
                } ?: throw IllegalStateException("Cannot open selected file")
                val text = String(bytes, Charsets.UTF_8)
                notifyJsPickedFile(displayName, text, "")
            } catch (e: Exception) {
                Log.e("KwikFile", "File import failed", e)
                notifyJsPickedFile("", "", e.message ?: "Failed to read file")
            }
        }.start()
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT

        ensureDefaultProfile()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        WebView.setWebContentsDebuggingEnabled(true)

        webView = WebView(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(Color.TRANSPARENT)
            overScrollMode = WebView.OVER_SCROLL_NEVER
            isVerticalScrollBarEnabled = false
            isHorizontalScrollBarEnabled = false
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                databaseEnabled = true
                allowFileAccess = true
                allowContentAccess = true
                mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
                cacheMode = WebSettings.LOAD_DEFAULT
                textZoom = 100
                useWideViewPort = true
                loadWithOverviewMode = false
            }
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    pushSafeInsetsToJs()
                    notifyJsVpnState(KwikVpnService.currentState, KwikVpnService.lastError)
                }
            }
            webChromeClient = object : WebChromeClient() {
                override fun onConsoleMessage(cm: ConsoleMessage?): Boolean {
                    if (cm != null) {
                        Log.w("KwikWeb", "${cm.messageLevel()}: ${cm.message()} (${cm.sourceId()}:${cm.lineNumber()})")
                    }
                    return true
                }
            }
            addJavascriptInterface(KwikAndroidBridge(), "KwikNative")
            loadUrl("file:///android_asset/mobile/index.html")
        }

        setContentView(webView)

        ViewCompat.setOnApplyWindowInsetsListener(webView) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            val density = resources.displayMetrics.density.coerceAtLeast(1f)
            safeTopPx = Math.round(bars.top / density)
            safeBottomPx = Math.round(bars.bottom / density)
            pushSafeInsetsToJs()
            insets
        }

        KwikVpnService.stateListener = { state, err ->
            runOnUiThread { notifyJsVpnState(state, err) }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                webView.evaluateJavascript(
                    "(window.__kwikHandleBack && window.__kwikHandleBack()) ? 'handled' : 'exit'"
                ) { res ->
                    if (res == null || !res.contains("handled")) {
                        isEnabled = false
                        onBackPressedDispatcher.onBackPressed()
                    }
                }
            }
        })
    }

    override fun onDestroy() {
        KwikVpnService.stateListener = null
        super.onDestroy()
    }

    private fun pushSafeInsetsToJs() {
        if (!::webView.isInitialized) return
        val js = """
            (function(){
              document.documentElement.style.setProperty('--safe-top', '${safeTopPx}px');
              document.documentElement.style.setProperty('--safe-bottom', '${safeBottomPx}px');
              if (window.__kwikOnInsets) window.__kwikOnInsets(${safeTopPx}, ${safeBottomPx});
            })();
        """.trimIndent()
        webView.post { webView.evaluateJavascript(js, null) }
    }

    private fun notifyJsVpnState(state: String, err: String) {
        if (!::webView.isInitialized) return
        val safeErr = JSONObject.quote(err)
        val safeState = JSONObject.quote(state)
        webView.post {
            webView.evaluateJavascript(
                "window.__kwikOnVpnState && window.__kwikOnVpnState($safeState, $safeErr);",
                null
            )
        }
    }

    private fun notifyJsPickedFile(name: String, content: String, err: String) {
        if (!::webView.isInitialized) return
        val jsName = JSONObject.quote(name)
        val jsContent = JSONObject.quote(content)
        val jsErr = JSONObject.quote(err)
        webView.post {
            webView.evaluateJavascript(
                "window.__kwikOnPickedFile && window.__kwikOnPickedFile($jsName, $jsContent, $jsErr);",
                null
            )
        }
    }

    private fun launchVpnService(configJsonc: String, bypassLan: Boolean) {
        val intent = Intent(this, KwikVpnService::class.java).apply {
            putExtra(KwikVpnService.EXTRA_CONFIG, configJsonc)
            putExtra(KwikVpnService.EXTRA_BYPASS_LAN, bypassLan)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun ensureDefaultProfile() {
        val list = readProfilesMeta()
        if (list.length() == 0) {
            val id = "default"
            File(profilesDir, "$id.jsonc").writeText(KwikVpnService.DEFAULT_CONFIG)
            val obj = JSONObject().apply {
                put("id", id)
                put("name", "Default")
                put("updatedAt", System.currentTimeMillis())
            }
            list.put(obj)
            prefs.edit()
                .putString("profiles", list.toString())
                .putString("active_profile", id)
                .apply()
        }
    }

    private fun readProfilesMeta(): JSONArray {
        val raw = prefs.getString("profiles", "[]") ?: "[]"
        return runCatching { JSONArray(raw) }.getOrElse { JSONArray() }
    }

    inner class KwikAndroidBridge {
        @JavascriptInterface
        fun startVpn(configJsonc: String, bypassLan: Boolean) {
            runOnUiThread {
                pendingConfig = configJsonc.ifBlank { KwikVpnService.DEFAULT_CONFIG }
                pendingBypassLan = bypassLan
                val prep = VpnService.prepare(this@MainActivity)
                if (prep != null) {
                    vpnLauncher.launch(prep)
                } else {
                    launchVpnService(pendingConfig, pendingBypassLan)
                }
            }
        }

        @JavascriptInterface
        fun stopVpn() {
            runOnUiThread {
                val stopIntent = Intent(this@MainActivity, KwikVpnService::class.java).apply {
                    action = KwikVpnService.ACTION_STOP
                }
                startService(stopIntent)
            }
        }

        @JavascriptInterface
        fun getVpnState(): String {
            return JSONObject().apply {
                put("state", KwikVpnService.currentState)
                put("error", KwikVpnService.lastError)
            }.toString()
        }

        @JavascriptInterface
        fun getHealth(): String {
            return runCatching { Libkwik.healthJSON() }
                .getOrElse { """{"ok":false,"running":false}""" }
        }

        @JavascriptInterface
        fun selectOutbound(group: String, member: String): String {
            return runCatching {
                Libkwik.selectOutbound(group, member)
                JSONObject().put("ok", true).toString()
            }.getOrElse {
                JSONObject().put("ok", false).put("error", it.message ?: "error").toString()
            }
        }

        @JavascriptInterface
        fun setOutboundMode(mode: String): String {
            return runCatching {
                Libkwik.setOutboundMode(mode)
                JSONObject().put("ok", true).put("mode", mode).toString()
            }.getOrElse {
                JSONObject().put("ok", false).put("error", it.message ?: "error").toString()
            }
        }

        @JavascriptInterface
        fun reloadRules(): String {
            return runCatching {
                Libkwik.reloadRules()
                JSONObject().put("ok", true).toString()
            }.getOrElse {
                JSONObject().put("ok", false).put("error", it.message ?: "error").toString()
            }
        }

        @JavascriptInterface
        fun runDoctor(host: String, port: Int): String {
            return runCatching { Libkwik.doctorJSON(host, port) }
                .getOrElse { JSONObject().put("ok", false).put("diagnosis", it.message ?: "error").toString() }
        }

        @JavascriptInterface
        fun importUri(uri: String): String {
            return runCatching {
                val out = Libkwik.importURI(uri)
                JSONObject().put("ok", true).put("outbound", JSONObject(out)).toString()
            }.getOrElse {
                JSONObject().put("ok", false).put("error", it.message ?: "invalid URI").toString()
            }
        }

        @JavascriptInterface
        fun formatConfig(src: String): String {
            return runCatching {
                val out = Libkwik.formatConfig(src)
                JSONObject().put("ok", true).put("config", out).toString()
            }.getOrElse {
                JSONObject().put("ok", false).put("error", it.message ?: "format error").toString()
            }
        }

        @JavascriptInterface
        fun validateConfig(src: String): String {
            return runCatching {
                Libkwik.validateConfig(src)
                JSONObject().put("ok", true).toString()
            }.getOrElse {
                JSONObject().put("ok", false).put("error", it.message ?: "invalid config").toString()
            }
        }

        @JavascriptInterface
        fun listProfiles(): String {
            val arr = readProfilesMeta()
            val out = JSONArray()
            for (i in 0 until arr.length()) {
                val item = arr.getJSONObject(i)
                val id = item.getString("id")
                val f = File(profilesDir, "$id.jsonc")
                val content = if (f.exists()) f.readText() else KwikVpnService.DEFAULT_CONFIG
                out.put(JSONObject().apply {
                    put("id", id)
                    put("name", item.optString("name", id))
                    put("updatedAt", item.optLong("updatedAt", 0L))
                    put("config", content)
                })
            }
            return JSONObject().apply {
                put("activeId", prefs.getString("active_profile", "default"))
                put("profiles", out)
            }.toString()
        }

        @JavascriptInterface
        fun saveProfile(id: String, name: String, jsonc: String): String {
            val cleanId = id.ifBlank { UUID.randomUUID().toString().take(8) }
                .replace(Regex("[^a-zA-Z0-9_-]"), "_")
            val cleanName = name.trim().ifBlank { cleanId }
            File(profilesDir, "$cleanId.jsonc").writeText(jsonc)
            val arr = readProfilesMeta()
            var updated = false
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                if (o.getString("id") == cleanId) {
                    o.put("name", cleanName)
                    o.put("updatedAt", System.currentTimeMillis())
                    updated = true
                    break
                }
            }
            if (!updated) {
                arr.put(JSONObject().apply {
                    put("id", cleanId)
                    put("name", cleanName)
                    put("updatedAt", System.currentTimeMillis())
                })
            }
            prefs.edit().putString("profiles", arr.toString()).putString("active_profile", cleanId).apply()
            return JSONObject().put("ok", true).put("id", cleanId).toString()
        }

        @JavascriptInterface
        fun deleteProfile(id: String): String {
            val arr = readProfilesMeta()
            val next = JSONArray()
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                if (o.getString("id") != id) next.put(o)
            }
            if (next.length() == 0) {
                return JSONObject().put("ok", false).put("error", "Cannot delete last profile").toString()
            }
            File(profilesDir, "$id.jsonc").delete()
            val active = prefs.getString("active_profile", "")
            val nextActive = if (active == id) next.getJSONObject(0).getString("id") else active
            prefs.edit().putString("profiles", next.toString()).putString("active_profile", nextActive).apply()
            return JSONObject().put("ok", true).put("activeId", nextActive).toString()
        }

        @JavascriptInterface
        fun setActiveProfile(id: String) {
            prefs.edit().putString("active_profile", id).apply()
        }

        @JavascriptInterface
        fun getBypassLan(): Boolean = prefs.getBoolean("bypass_lan", true)

        @JavascriptInterface
        fun setBypassLan(enabled: Boolean) {
            prefs.edit().putBoolean("bypass_lan", enabled).apply()
        }

        @JavascriptInterface
        fun readClipboard(): String {
            var txt = ""
            val latch = java.util.concurrent.CountDownLatch(1)
            runOnUiThread {
                runCatching {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val item = cm.primaryClip?.getItemAt(0)
                    txt = item?.coerceToText(this@MainActivity)?.toString() ?: ""
                }
                latch.countDown()
            }
            runCatching { latch.await(250, TimeUnit.MILLISECONDS) }
            return txt
        }

        @JavascriptInterface
        fun requestClipboard(requestId: String) {
            runOnUiThread {
                val txt = runCatching {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val item = cm.primaryClip?.getItemAt(0)
                    item?.coerceToText(this@MainActivity)?.toString() ?: ""
                }.getOrElse { "" }
                val jsReq = JSONObject.quote(requestId)
                val jsTxt = JSONObject.quote(txt)
                if (::webView.isInitialized) {
                    webView.evaluateJavascript(
                        "window.__kwikOnClipboard && window.__kwikOnClipboard($jsReq, $jsTxt);",
                        null
                    )
                }
            }
        }

        @JavascriptInterface
        fun pickConfigFile() {
            runOnUiThread {
                runCatching {
                    filePickerLauncher.launch(arrayOf("*/*"))
                }.onFailure { e ->
                    Log.e("KwikFile", "Cannot launch file picker", e)
                    notifyJsPickedFile("", "", e.message ?: "Cannot open file picker")
                }
            }
        }

        @JavascriptInterface
        fun getPref(key: String, defVal: String): String {
            return prefs.getString("ui_$key", defVal) ?: defVal
        }

        @JavascriptInterface
        fun setPref(key: String, value: String) {
            prefs.edit().putString("ui_$key", value).apply()
        }

        @JavascriptInterface
        fun copyText(text: String) {
            runOnUiThread {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("kwik", text))
            }
        }

        @JavascriptInterface
        fun setStatusBarAppearance(isDark: Boolean) {
            runOnUiThread {
                val ctrl = WindowInsetsControllerCompat(window, window.decorView)
                ctrl.isAppearanceLightStatusBars = !isDark
                ctrl.isAppearanceLightNavigationBars = !isDark
                window.decorView.setBackgroundColor(
                    Color.parseColor(if (isDark) "#0B0D12" else "#F7F6F2")
                )
            }
        }

        @JavascriptInterface
        fun getSafeInsets(): String {
            return JSONObject().put("top", safeTopPx).put("bottom", safeBottomPx).toString()
        }

        @JavascriptInterface
        fun exportMitmCA(): String {
            return try {
                val conn = (URL("http://127.0.0.1:10811/mitm/ca.crt").openConnection() as HttpURLConnection).apply {
                    connectTimeout = 3000
                    readTimeout = 3000
                }
                if (conn.responseCode != 200) {
                    return JSONObject().put("ok", false).put("error", "MITM not configured (HTTP ${conn.responseCode})").toString()
                }
                val pem = conn.inputStream.bufferedReader().use { it.readText() }
                conn.disconnect()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val values = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, "kwik-ca.crt")
                        put(MediaStore.Downloads.MIME_TYPE, "application/x-x509-ca-cert")
                        put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                    }
                    val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    if (uri != null) {
                        contentResolver.openOutputStream(uri)?.use { it.write(pem.toByteArray()) }
                    }
                } else {
                    val f = File(cacheDir, "kwik-ca.crt").apply { writeText(pem) }
                    f.setReadable(true, false)
                }
                JSONObject().put("ok", true).put("message", "Saved kwik-ca.crt to Downloads").toString()
            } catch (e: Exception) {
                JSONObject().put("ok", false).put("error", e.message ?: "export failed").toString()
            }
        }
    }
}
