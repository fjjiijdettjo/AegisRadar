package com.aegis.radar

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer

class AegisVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile private var isRunning = false

    companion object {
        var blockedCount = 0
        var inspectedCount = 0
        var onEvent: ((String, Int, Int) -> Unit)? = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "STOP") {
            stopRadar()
            return START_NOT_STICKY
        }
        if (!isRunning) {
            ThreatEngine.updateThreatFeeds { total ->
                onEvent?.invoke("📡 تم تحديث قاعدة الاستخبارات: $total تهديد نشط", inspectedCount, blockedCount)
            }
            startRadar()
        }
        return START_STICKY
    }

    private fun startRadar() {
        val builder = Builder()
            .setSession("Aegis Radar V2")
            .addAddress("10.0.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")

        vpnInterface = builder.establish()
        isRunning = true

        Thread { inspectLoop() }.start()
    }

    private fun inspectLoop() {
        val fd = vpnInterface?.fileDescriptor ?: return
        val input = FileInputStream(fd)
        val output = FileOutputStream(fd)
        val buffer = ByteBuffer.allocate(32767)

        while (isRunning) {
            try {
                val len = input.read(buffer.array())
                if (len > 0) {
                    buffer.limit(len)
                    inspectedCount++
                    val destIp = extractDestIp(buffer)
                    val domain = extractDnsQuery(buffer, len)

                    if (destIp != null) {
                        val threatAlert = ThreatEngine.analyzeTraffic(destIp, domain, len)
                        if (threatAlert != null) {
                            blockedCount++
                            onEvent?.invoke(threatAlert, inspectedCount, blockedCount)
                            buffer.clear()
                            continue // إسقاط الحزمة فوراً
                        }
                    }
                    output.write(buffer.array(), 0, len)
                    buffer.clear()
                }
            } catch (_: Exception) {}
        }
    }

    private fun extractDestIp(buf: ByteBuffer): String? {
        if (buf.limit() < 20) return null
        val version = (buf.get(0).toInt() shr 4) and 0xF
        if (version != 4) return null
        return "${buf.get(16).toInt() and 0xFF}.${buf.get(17).toInt() and 0xFF}.${buf.get(18).toInt() and 0xFF}.${buf.get(19).toInt() and 0xFF}"
    }

    private fun extractDnsQuery(buf: ByteBuffer, len: Int): String? {
        // فحص حزم UDP على المنفذ 53 (DNS)
        if (len < 40 || (buf.get(9).toInt() and 0xFF) != 17) return null
        val ihl = (buf.get(0).toInt() and 0x0F) * 4
        val destPort = ((buf.get(ihl + 2).toInt() and 0xFF) shl 8) or (buf.get(ihl + 3).toInt() and 0xFF)
        if (destPort != 53) return null

        var pos = ihl + 8 + 12 // بداية قسم السؤال في DNS
        val sb = StringBuilder()
        while (pos < len) {
            val labelLen = buf.get(pos).toInt() and 0xFF
            if (labelLen == 0 || pos + labelLen >= len) break
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 1..labelLen) {
                sb.append((buf.get(pos + i).toInt() and 0xFF).toChar())
            }
            pos += labelLen + 1
        }
        return if (sb.isNotEmpty()) sb.toString().lowercase() else null
    }

    private fun stopRadar() {
        isRunning = false
        vpnInterface?.close()
        stopSelf()
    }
}
