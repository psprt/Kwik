package dev.psprt.kwik

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import libkwik.Libkwik

class MainActivity : AppCompatActivity() {
    private lateinit var statusText: TextView
    private lateinit var configInput: EditText
    private lateinit var toggleBtn: Button
    private lateinit var controlPanel: LinearLayout
    private lateinit var boardView: WebView
    private var running = false
    private var showingBoard = false

    private val vpnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            launchService()
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 48, 36, 36)
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 0, 0, 16)
        }
        val title = TextView(this).apply {
            text = getString(R.string.app_name)
            textSize = 22f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val switchViewBtn = Button(this).apply {
            text = getString(R.string.btn_board)
            setOnClickListener {
                showingBoard = !showingBoard
                if (showingBoard) {
                    controlPanel.visibility = View.GONE
                    boardView.visibility = View.VISIBLE
                    text = getString(R.string.btn_control)
                } else {
                    boardView.visibility = View.GONE
                    controlPanel.visibility = View.VISIBLE
                    text = getString(R.string.btn_board)
                }
            }
        }
        header.addView(title)
        header.addView(switchViewBtn)
        root.addView(header)

        controlPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        statusText = TextView(this).apply {
            text = getString(R.string.status_stopped)
            setPadding(0, 8, 0, 16)
        }
        configInput = EditText(this).apply {
            setText(KwikVpnService.DEFAULT_CONFIG.trim())
            minLines = 10
        }
        toggleBtn = Button(this).apply {
            text = getString(R.string.btn_start)
            setOnClickListener {
                if (!running) {
                    val prep = VpnService.prepare(this@MainActivity)
                    if (prep != null) vpnLauncher.launch(prep) else launchService()
                } else {
                    val stopIntent = Intent(this@MainActivity, KwikVpnService::class.java).apply {
                        action = KwikVpnService.ACTION_STOP
                    }
                    startService(stopIntent)
                    running = false
                    statusText.text = getString(R.string.status_stopped)
                    text = getString(R.string.btn_start)
                }
            }
        }
        val healthBtn = Button(this).apply {
            text = getString(R.string.btn_health)
            setOnClickListener {
                Thread {
                    val json = runCatching { Libkwik.healthJSON() }.getOrElse { it.message ?: "error" }
                    runOnUiThread { statusText.text = json }
                }.start()
            }
        }
        controlPanel.addView(statusText)
        controlPanel.addView(configInput)
        controlPanel.addView(toggleBtn)
        controlPanel.addView(healthBtn)
        root.addView(controlPanel)

        boardView = WebView(this).apply {
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            webViewClient = WebViewClient()
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = true
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
            loadUrl("file:///android_asset/ui/index.html")
        }
        root.addView(boardView)

        setContentView(root)
    }

    private fun launchService() {
        val intent = Intent(this, KwikVpnService::class.java).apply {
            putExtra(KwikVpnService.EXTRA_CONFIG, configInput.text.toString())
        }
        startService(intent)
        running = true
        statusText.text = getString(R.string.status_running)
        toggleBtn.text = getString(R.string.btn_stop)
    }
}
