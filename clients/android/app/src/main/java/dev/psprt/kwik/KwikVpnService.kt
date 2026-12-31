package dev.psprt.kwik

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import libkwik.Libkwik
import libkwik.SocketProtector

class KwikVpnService : VpnService(), SocketProtector {
    private var tunInterface: ParcelFileDescriptor? = null

    override fun protect(fd: Int): Boolean {
        return super.protect(fd)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        val configJsonc = intent?.getStringExtra(EXTRA_CONFIG) ?: DEFAULT_CONFIG
        startTunnel(configJsonc)
        return START_STICKY
    }

    private fun startTunnel(configJsonc: String) {
        stopTunnel()
        val pfd = Builder()
            .setSession("Kwik")
            .setMtu(1500)
            .addAddress("172.24.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.1")
            .establish() ?: return

        tunInterface = pfd
        Libkwik.startEngine(configJsonc, pfd.fd, this)
    }

    private fun stopTunnel() {
        runCatching { Libkwik.stopEngine() }
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "dev.psprt.kwik.STOP"
        const val EXTRA_CONFIG = "config_jsonc"
        const val DEFAULT_CONFIG = """
{
  "mode": "client",
  "api_listen": "127.0.0.1:10811",
  "dns": { "fakeip_enabled": true },
  "inbounds": [],
  "outbounds": [
    { "tag": "direct", "type": "direct" },
    { "tag": "block", "type": "block" }
  ],
  "route": { "rules": [], "final": "direct" }
}
"""
    }
}
