package dev.psprt.kwik

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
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
    private var running = false

    private val vpnLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            launchService()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
        }
        val title = TextView(this).apply {
            text = getString(R.string.app_name)
            textSize = 24f
        }
        statusText = TextView(this).apply {
            text = getString(R.string.status_stopped)
            setPadding(0, 16, 0, 24)
        }
        configInput = EditText(this).apply {
            setText(KwikVpnService.DEFAULT_CONFIG.trim())
            minLines = 8
        }
        val toggleBtn = Button(this).apply {
            text = getString(R.string.btn_start)
            setOnClickListener {
                if (!running) {
                    val prep = VpnService.prepare(this@MainActivity)
                    if (prep != null) vpnLauncher.launch(prep) else launchService()
                    text = getString(R.string.btn_stop)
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
            setOnClickListener { statusText.text = Libkwik.healthJSON() }
        }
        root.addView(title)
        root.addView(statusText)
        root.addView(configInput)
        root.addView(toggleBtn)
        root.addView(healthBtn)
        setContentView(root)
    }

    private fun launchService() {
        val intent = Intent(this, KwikVpnService::class.java).apply {
            putExtra(KwikVpnService.EXTRA_CONFIG, configInput.text.toString())
        }
        startService(intent)
        running = true
        statusText.text = getString(R.string.status_running)
    }
}
