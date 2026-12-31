package dev.psprt.kwik

import android.content.Intent
import android.net.VpnService
import android.util.Log
import libkwik.Libkwik
import libkwik.SocketProtector
import java.util.concurrent.Executors

class KwikVpnService : VpnService(), SocketProtector {
    private val executor = Executors.newSingleThreadExecutor()

    @Volatile
    private var active = false

    override fun protect(fd: Int): Boolean {
        return super.protect(fd)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            executor.execute {
                stopTunnel()
                stopSelf()
            }
            return START_NOT_STICKY
        }
        val configJsonc = intent?.getStringExtra(EXTRA_CONFIG) ?: DEFAULT_CONFIG
        executor.execute { startTunnel(configJsonc) }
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

        // Transfer FD ownership directly to Go's tun.OpenFromFD to prevent double-close.
        val detachedFd = pfd.detachFd()
        try {
            Libkwik.startEngine(configJsonc, detachedFd, this)
            active = true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Kwik engine", e)
            active = false
        }
    }

    private fun stopTunnel() {
        active = false
        runCatching { Libkwik.stopEngine() }
    }

    override fun onDestroy() {
        executor.execute { stopTunnel() }
        executor.shutdown()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "KwikVpnService"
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
