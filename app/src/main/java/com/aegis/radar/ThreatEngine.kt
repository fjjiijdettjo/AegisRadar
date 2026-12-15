package com.aegis.radar

import java.net.URL
import java.util.concurrent.ConcurrentHashMap

object ThreatEngine {
    val maliciousIps = ConcurrentHashMap.newKeySet<String>().apply {
        addAll(listOf("185.220.101.1", "45.33.32.156", "192.0.2.99", "89.248.165.0"))
    }

    val maliciousDomains = ConcurrentHashMap.newKeySet<String>().apply {
        addAll(listOf("doubleclick.net", "tracking.miui.com", "evil-tracker.xyz", "c2-server.net", "ads.google.com"))
    }

    private val ipBurstCounter = ConcurrentHashMap<String, Int>()
    private var lastResetTime = System.currentTimeMillis()

    // تحديث قاعدة التهديدات من مصدر استخباراتي مفتوح
    fun updateThreatFeeds(onComplete: (Int) -> Unit) {
        Thread {
            try {
                val url = URL("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt")
                val lines = url.readText().lines()
                var added = 0
                for (line in lines) {
                    val clean = line.trim()
                    if (clean.isNotEmpty() && !clean.startsWith("#")) {
                        if (maliciousIps.add(clean)) added++
                    }
                }
                onComplete(maliciousIps.size)
            } catch (e: Exception) {
                onComplete(maliciousIps.size)
            }
        }.start()
    }

    fun analyzeTraffic(destIp: String, domain: String?, packetSize: Int): String? {
        // 1. فحص السمعة الاستخباراتية للـ IP
        if (maliciousIps.contains(destIp)) {
            return "🚨 [استخبارات] حظر اتصال بسيرفر خبيث معروف: $destIp"
        }

        // 2. فحص أسماء النطاقات (DNS)
        if (domain != null && maliciousDomains.any { domain.endsWith(it) }) {
            return "🕸️ [DNS] حظر نطاق تجسس/تتبع: $domain"
        }

        // 3. كشف الشذوذ: تسريب بيانات ضخم
        if (packetSize > 14500) {
            return "⚠️ [شذوذ] محاولة إرسال حزمة بيانات ضخمة ($packetSize bytes) إلى $destIp"
        }

        // 4. كشف المسح السريع (Beaconing / Flood)
        val now = System.currentTimeMillis()
        if (now - lastResetTime > 10_000) {
            ipBurstCounter.clear()
            lastResetTime = now
        }
        val count = (ipBurstCounter[destIp] ?: 0) + 1
        ipBurstCounter[destIp] = count
        if (count > 120) {
            return "⚡ [سلوك مشبوه] نشاط اتصال متكرر غير طبيعي ($count طلب/10ث) نحو $destIp"
        }

        return null
    }
}
