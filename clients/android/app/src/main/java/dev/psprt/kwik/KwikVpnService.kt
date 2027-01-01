package dev.psprt.kwik

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import libkwik.Libkwik
import libkwik.SocketProtector
import java.util.concurrent.Executors

class KwikVpnService : VpnService(), SocketProtector {
    private val executor = Executors.newSingleThreadExecutor()

    override fun protect(fd: Int): Boolean {
        return super.protect(fd)
    }

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            executor.execute {
                stopTunnel()
                stopForegroundCompat()
                stopSelf()
            }
            return START_NOT_STICKY
        }

        val configJsonc = intent?.getStringExtra(EXTRA_CONFIG) ?: DEFAULT_CONFIG
        val bypassLan = intent?.getBooleanExtra(EXTRA_BYPASS_LAN, true) ?: true

        startForegroundCompat(buildNotification())
        updateState("CONNECTING", "")

        executor.execute { startTunnel(configJsonc, bypassLan) }
        return START_STICKY
    }

    private fun startTunnel(configJsonc: String, bypassLan: Boolean) {
        try {
            runCatching { Libkwik.stopEngine() }
            val builder = Builder()
                .setSession("Kwik")
                .setMtu(1500)
                .addAddress("172.24.0.1", 30)
                .addDnsServer("198.18.0.1")

            if (bypassLan) {
                // Exclude RFC1918 / link-local / loopback by adding non-LAN IPv4 prefixes.
                // On Android API 33+, excludeRoute is available; for API 24-32 keep self disallowed.
                builder.addRoute("0.0.0.0", 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    runCatching { builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("10.0.0.0"), 8)) }
                    runCatching { builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("172.16.0.0"), 12)) }
                    runCatching { builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("192.168.0.0"), 16)) }
                    runCatching { builder.excludeRoute(android.net.IpPrefix(java.net.InetAddress.getByName("127.0.0.0"), 8)) }
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
            }

            // Always exclude Kwik itself from the VPN to prevent loopback routing loops.
            runCatching { builder.addDisallowedApplication(packageName) }

            val pfd = builder.establish()
                ?: throw IllegalStateException("VpnService.establish() returned null")

            // Transfer FD ownership directly to Go's tun.OpenFromFD to prevent double-close.
            val detachedFd = pfd.detachFd()
            Libkwik.startEngine(configJsonc, detachedFd, this)
            updateState("RUNNING", "")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start Kwik engine", e)
            runCatching { Libkwik.stopEngine() }
            updateState("ERROR", e.message ?: "Failed to start Kwik engine")
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun stopTunnel() {
        runCatching { Libkwik.stopEngine() }
        updateState("STOPPED", "")
    }

    override fun onRevoke() {
        executor.execute {
            stopTunnel()
            stopForegroundCompat()
            stopSelf()
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        executor.execute {
            stopTunnel()
            stopForegroundCompat()
        }
        executor.shutdown()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val piFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val openPending = PendingIntent.getActivity(this, 0, openIntent, piFlags)

        val stopIntent = Intent(this, KwikVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(this, 1, stopIntent, piFlags)

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(getString(R.string.notif_running_title))
            .setContentText(getString(R.string.notif_running_text))
            .setOngoing(true)
            .setContentIntent(openPending)
            .addAction(0, getString(R.string.notif_stop), stopPending)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    companion object {
        private const val TAG = "KwikVpnService"
        private const val CHANNEL_ID = "kwik_vpn"
        private const val NOTIF_ID = 1081

        const val ACTION_STOP = "dev.psprt.kwik.STOP"
        const val EXTRA_CONFIG = "config_jsonc"
        const val EXTRA_BYPASS_LAN = "bypass_lan"

        @Volatile
        var currentState: String = "STOPPED"
            private set

        @Volatile
        var lastError: String = ""
            private set

        @Volatile
        var stateListener: ((String, String) -> Unit)? = null

        private fun updateState(state: String, err: String) {
            currentState = state
            lastError = err
            stateListener?.invoke(state, err)
        }

        const val DEFAULT_CONFIG = """{
  "mode": "client",
  "api_listen": "127.0.0.1:10811",
  "dns": {
    "fakeip_enabled": true
  },
  "inbounds": [
    {
      "tag": "mixed-in",
      "type": "mixed",
      "listen": "127.0.0.1:10810"
    }
  ],
  "outbounds": [
    {
      "tag": "direct",
      "type": "direct"
    },
    {
      "tag": "block",
      "type": "block"
    },
    {
      "tag": "proxy",
      "type": "selector",
      "outbounds": ["direct", "block"],
      "default": "direct"
    }
  ],
  "route": {
    "rules": [],
    "final": "proxy"
  }
}"""
    }
}
